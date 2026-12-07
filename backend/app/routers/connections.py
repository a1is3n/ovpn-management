import json
import time
import asyncio
import datetime
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import func
from jose import JWTError, jwt
from backend.app.database import get_db, SessionLocal
from backend.app.auth import get_current_admin, create_access_token
from backend.app.config import settings
from backend.app.models import AdminUser, VpnDevice, TrafficSnapshot, SystemLog
from backend.app.services import openvpn_manager, device_lifecycle, ip_pool
from backend.app.services.log_service import log_event, resolve_user_names

router = APIRouter(prefix="/api/connections", tags=["connections"])


@router.get("/active")
async def get_active_connections(
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """Return list of currently connected OpenVPN clients."""
    try:
        # Off the event loop: a stuck management socket here froze every
        # request, /api/health included (same reason the SSE feed does this).
        return await run_in_threadpool(openvpn_manager.get_active_connections, db)
    except openvpn_manager.ManagementUnavailableError as e:
        raise HTTPException(status_code=503, detail=str(e))


@router.post("/kick")
async def kick_device(
    device_username: str,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """Disconnect a device and disable it."""
    device = db.query(VpnDevice).filter(VpnDevice.device_username == device_username).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    user = device.user
    device_name = device.name
    actor = user.email if user else None

    # Lifecycle service: is_active=False → atomic firewall rebuild (cuts access)
    # → clear poller state + kill session + remove CCD. Raises 502 if the
    # firewall can't be updated, so a failed kick never reports false success.
    device_lifecycle.set_device_active(db, device, False)

    log_event("VPN_DISCONNECT", "WARNING",
              actor=actor,
              device_name=device_name,
              details="Admin panelinden kick edildi (cihaz devre dışı bırakıldı)")

    return {"status": "success", "message": f"Device '{device_name}' disabled ({actor or device_username})"}


@router.get("/recent")
async def get_recent_connections(
    limit: int = Query(15, ge=1, le=50),
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    """Recent VPN connect/disconnect events for the dashboard 'Son Bağlantılar' feed.

    Sourced from SystemLog (written by the poller for organic events and by the
    kick endpoint), so it shows session history even for devices that are no
    longer connected — unlike /active which only lists live sessions.
    """
    logs = (
        db.query(SystemLog)
        .filter(SystemLog.event_type.in_(["VPN_CONNECT", "VPN_DISCONNECT"]))
        .order_by(SystemLog.timestamp.desc())
        .limit(limit)
        .all()
    )
    names = resolve_user_names(db, (log.actor for log in logs))
    return [
        {
            "id": log.id,
            "timestamp": log.timestamp.isoformat() + "Z",
            "event_type": log.event_type,
            "actor": log.actor,
            "user_full_name": names.get(log.actor),
            "device_name": log.device_name,
            "ip_address": log.ip_address,
            "details": log.details,
        }
        for log in logs
    ]


@router.get("/stats")
async def get_connection_stats(
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """Return hourly active connection counts for the last 24 hours."""
    since = datetime.datetime.utcnow() - datetime.timedelta(hours=24)

    rows = (
        db.query(
            func.strftime("%Y-%m-%dT%H:00:00", TrafficSnapshot.recorded_at).label("hour"),
            func.count(func.distinct(TrafficSnapshot.device_username)).label("active_count"),
        )
        .filter(TrafficSnapshot.recorded_at >= since, TrafficSnapshot.is_active == True)
        .group_by("hour")
        .order_by("hour")
        .all()
    )

    return [{"hour": r.hour + "Z", "active_count": r.active_count} for r in rows]


@router.get("/ip-pool")
async def get_ip_pool(
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """VPN IP pool occupancy for the dashboard card.

    `warn` carries the server-side threshold decision so the UI doesn't hold a
    second copy of it.
    """
    return ip_pool.pool_usage(db)


@router.get("/sse-ticket")
async def sse_ticket(admin: AdminUser = Depends(get_current_admin)):
    """Issue a short-lived (300s), single-purpose token for opening the SSE stream.

    EventSource cannot send Authorization headers, so the token must go in the
    URL. Rather than exposing the 24h admin JWT in URLs / proxy logs, the client
    fetches this 300s `scope=sse` ticket (with its bearer header) and uses it only
    to open the stream.
    """
    ticket = create_access_token(
        data={"sub": admin.username, "scope": "sse"},
        expires_delta=timedelta(seconds=300),
    )
    return {"ticket": ticket}


@router.get("/sse")
async def sse_connections(token: str = Query(None)):
    """Server-Sent Events stream of live OpenVPN connections (5-second interval).

    Authenticated via a short-lived `scope=sse` ticket from /sse-ticket.

    Deliberately takes NO `Depends(get_db)` session: a yield-dependency is torn
    down only after the response finishes, which for a stream means minutes —
    the session (and its open SQLite read transaction) would be held that whole
    time, once per open dashboard. The ticket check uses a short-lived session
    below, and each tick opens/closes its own.
    """
    if not token:
        raise HTTPException(status_code=401, detail="Token required")
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        username: str = payload.get("sub")
        # Only accept dedicated SSE tickets — never a full admin token or a
        # pre-2FA (totp_pending) partial token.
        if not username or payload.get("scope") != "sse":
            raise HTTPException(status_code=401, detail="Invalid token")
        ticket_exp = payload.get("exp")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

    # Short-lived session, closed before streaming starts. Only the username is
    # carried into the generator — no detached ORM instance to accidentally touch.
    auth_db = SessionLocal()
    try:
        admin = auth_db.query(AdminUser).filter(
            AdminUser.username == username, AdminUser.is_active == True
        ).first()
        admin_username = admin.username if admin else None
    finally:
        auth_db.close()
    if not admin_username:
        raise HTTPException(status_code=401, detail="Admin not found or inactive")

    def _fetch_connections() -> list[dict]:
        # Session opened and closed inside the worker thread that uses it.
        db_loop = SessionLocal()
        try:
            return openvpn_manager.get_active_connections(db_loop)
        finally:
            db_loop.close()

    async def event_generator():
        print(f"[SSE] Admin '{admin_username}' connected to live stream.")
        try:
            while True:
                # The 300s ticket only authorizes opening the stream; stop emitting
                # once it expires so a long-lived stream can't outlive its ticket.
                # The client transparently reconnects with a fresh ticket.
                # `exp` is a UTC epoch (jose), so compare against time.time() — NOT
                # utcnow().timestamp(), which misreads a naive UTC value as local.
                if ticket_exp and time.time() >= ticket_exp:
                    print(f"[SSE] Ticket expired for '{admin_username}' — closing stream.")
                    break
                try:
                    # Off the event loop: the management socket read blocks (up
                    # to its timeout, and behind the lock the poller also holds).
                    # Inline, a hung interface stalled every request on the
                    # server — /api/health included — once per open dashboard.
                    connections = await run_in_threadpool(_fetch_connections)
                    yield f"data: {json.dumps(connections)}\n\n"
                except openvpn_manager.ManagementUnavailableError as e:
                    payload = {"error": "management_unavailable", "detail": str(e)}
                    yield f"event: management_unavailable\ndata: {json.dumps(payload)}\n\n"
                except Exception as e:
                    print(f"[SSE] Stream error: {e}")
                await asyncio.sleep(5)
        except asyncio.CancelledError:
            print(f"[SSE] Admin '{admin_username}' disconnected.")

    return StreamingResponse(event_generator(), media_type="text/event-stream")
