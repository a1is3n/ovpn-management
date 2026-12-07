import csv
import datetime as dt
import io
from datetime import date, datetime, timedelta
from typing import List, Optional
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.cell import WriteOnlyCell
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from sqlalchemy import or_
from backend.app.database import get_db
from backend.app.auth import get_current_admin, create_access_token
from backend.app.config import brand_slug, settings
from backend.app.models import AdminUser, SystemLog, VpnDailyUsage, VpnUser
from backend.app.services.log_service import resolve_user_names
from backend.app.services.search import like_term
from backend.app.services import stats_poller

router = APIRouter(prefix="/api/logs", tags=["logs"])

_FORMULA_PREFIXES = frozenset('=+-@\t\r\n')


def _formula_safe(v) -> str:
    """Prefix formula-like cells with ' so spreadsheet apps don't execute them."""
    s = str(v) if v is not None else ''
    return ("'" + s) if s and s[0] in _FORMULA_PREFIXES else s


def _encode_csv_chunk(text: str, *, bom: bool = False) -> bytes:
    """Encode CSV as UTF-8; BOM on the first chunk keeps Excel happy."""
    return text.encode("utf-8-sig" if bom else "utf-8")


def _require_export_admin(token: Optional[str], db: Session) -> AdminUser:
    if not token:
        raise HTTPException(status_code=401, detail="Token required")
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

    username: str = payload.get("sub")
    scope: str = payload.get("scope", "")
    if not username or scope != "export":
        raise HTTPException(status_code=401, detail="Invalid token")

    admin = db.query(AdminUser).filter(AdminUser.username == username, AdminUser.is_active == True).first()
    if not admin:
        raise HTTPException(status_code=401, detail="Admin not found")
    return admin


def _local_midnight_utc(day: str, next_day: bool = False) -> dt.datetime:
    """Start of a REPORT_TIMEZONE calendar day as the naive UTC that SystemLog stores.

    The date pickers send the admin's local day and the table renders local
    times; comparing the bare date against UTC timestamps shifted the window by
    the offset (on UTC+3, "bugün" hid 00:00–03:00 and pulled in tomorrow's
    first three hours). Same calendar as the daily usage rollup.
    """
    d = dt.date.fromisoformat(day[:10])
    if next_day:
        d += dt.timedelta(days=1)
    local = dt.datetime.combine(d, dt.time.min, tzinfo=stats_poller._report_tz())
    return local.astimezone(dt.timezone.utc).replace(tzinfo=None)


def _build_query(
    db: Session,
    event_type: Optional[str],
    severity: Optional[str],
    search: Optional[str],
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
):
    query = db.query(SystemLog).order_by(SystemLog.timestamp.desc())
    if event_type:
        types = [t.strip() for t in event_type.split(",") if t.strip()]
        query = query.filter(SystemLog.event_type.in_(types))
    if severity:
        query = query.filter(SystemLog.severity == severity)
    if search:
        term = like_term(search)
        conditions = [
            SystemLog.actor.ilike(term, escape="\\"),
            SystemLog.device_name.ilike(term, escape="\\"),
            SystemLog.details.ilike(term, escape="\\"),
            SystemLog.ip_address.ilike(term, escape="\\"),
        ]
        # The log row stores only the email, but the UI shows the person's name —
        # match on it too, otherwise searching a name you can see returns nothing.
        name_emails = [
            email for (email,) in
            db.query(VpnUser.email).filter(VpnUser.full_name.ilike(term, escape="\\")).all()
        ]
        if name_emails:
            conditions.append(SystemLog.actor.in_(name_emails))
        query = query.filter(or_(*conditions))
    if from_date:
        try:
            query = query.filter(SystemLog.timestamp >= _local_midnight_utc(from_date))
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Geçersiz from_date formatı: '{from_date}' (ör. 2026-01-15)")
    if to_date:
        try:
            query = query.filter(SystemLog.timestamp < _local_midnight_utc(to_date, next_day=True))
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Geçersiz to_date formatı: '{to_date}' (ör. 2026-01-15)")
    return query


@router.get("")
async def get_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    event_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    from_date: Optional[str] = Query(None),
    to_date: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    query = _build_query(db, event_type, severity, search, from_date, to_date)
    total = query.count()
    logs = query.offset(offset).limit(limit).all()
    names = resolve_user_names(db, (log.actor for log in logs))

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "logs": [
            {
                "id": log.id,
                "timestamp": log.timestamp.isoformat() + "Z",
                "event_type": log.event_type,
                "severity": log.severity,
                "actor": log.actor,
                "user_full_name": names.get(log.actor),
                "device_name": log.device_name,
                "ip_address": log.ip_address,
                "details": log.details,
            }
            for log in logs
        ],
    }


@router.get("/connection-summary")
async def get_connection_summary(
    day: date = Query(..., description="YYYY-MM-DD"),
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    rows = (
        db.query(VpnDailyUsage)
        .filter(VpnDailyUsage.usage_date == day)
        .order_by(VpnDailyUsage.user_email.asc(), VpnDailyUsage.device_name_snapshot.asc())
        .all()
    )

    total_rx = sum((row.rx_bytes or 0) for row in rows)
    total_tx = sum((row.tx_bytes or 0) for row in rows)
    total_connections = sum((row.connection_count or 0) for row in rows)
    total_users = len({row.user_id for row in rows})
    names = resolve_user_names(db, (row.user_email for row in rows))

    return {
        "date": day.isoformat(),
        "total_users": total_users,
        "total_devices": len(rows),
        "total_connections": total_connections,
        "rx_bytes": total_rx,
        "tx_bytes": total_tx,
        "total_bytes": total_rx + total_tx,
        "rows": [
            {
                "user_id": row.user_id,
                "user_email": row.user_email,
                "user_full_name": names.get(row.user_email),
                "device_id": row.device_id,
                "device_name": row.device_name_snapshot,
                "device_username": row.device_username,
                "connection_count": row.connection_count or 0,
                "rx_bytes": row.rx_bytes or 0,
                "tx_bytes": row.tx_bytes or 0,
                "total_bytes": (row.rx_bytes or 0) + (row.tx_bytes or 0),
                "last_seen_at": row.last_seen_at.isoformat() + "Z" if row.last_seen_at else None,
            }
            for row in rows
        ],
    }


@router.get("/export-ticket")
async def export_ticket(admin: AdminUser = Depends(get_current_admin)):
    """Issue a short-lived (60s) token scoped to log export.
    Frontend fetches this with Bearer auth, then uses the ticket in the
    download URL so the full admin token never appears in browser history."""
    ticket = create_access_token(
        {"sub": admin.username, "scope": "export"},
        expires_delta=timedelta(seconds=60),
    )
    return {"ticket": ticket}


@router.get("/export.csv")
async def export_logs_csv(
    event_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    from_date: Optional[str] = Query(None),
    to_date: Optional[str] = Query(None),
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    _require_export_admin(token, db)

    # yield_per streams rows off the cursor instead of materialising every
    # matching log first — an unfiltered export covers the full 90-day retention.
    logs = _build_query(db, event_type, severity, search, from_date, to_date).yield_per(500)

    def generate():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Zaman (UTC)", "Olay Tipi", "Önem", "Aktör", "Cihaz", "IP Adresi", "Detay"])
        yield _encode_csv_chunk(buf.getvalue(), bom=True)
        for log in logs:
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow([
                log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                _formula_safe(log.event_type),
                _formula_safe(log.severity),
                _formula_safe(log.actor),
                _formula_safe(log.device_name),
                _formula_safe(log.ip_address),
                _formula_safe(log.details),
            ])
            yield _encode_csv_chunk(buf.getvalue())

    return StreamingResponse(
        generate(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={brand_slug()}-logs-{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/export.xlsx")
async def export_logs_xlsx(
    event_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    from_date: Optional[str] = Query(None),
    to_date: Optional[str] = Query(None),
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    _require_export_admin(token, db)

    logs = _build_query(db, event_type, severity, search, from_date, to_date).yield_per(500)

    # write_only keeps at most one row in memory instead of building the whole
    # sheet first; same columns and styling as before.
    wb = openpyxl.Workbook(write_only=True)
    ws = wb.create_sheet("Sistem Günlükleri")

    col_widths = [20, 22, 10, 28, 18, 18, 50]
    for col, width in enumerate(col_widths, 1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(col)].width = width

    headers = ["Zaman (UTC)", "Olay Tipi", "Önem", "Aktör", "Cihaz", "IP Adresi", "Detay"]
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(bold=True, color="06B6D4")
    header_row = []
    for h in headers:
        cell = WriteOnlyCell(ws, value=h)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center")
        header_row.append(cell)
    ws.append(header_row)

    severity_colors = {"INFO": "06B6D4", "WARNING": "F59E0B", "ERROR": "EF4444"}

    for log in logs:
        sev_cell = WriteOnlyCell(ws, value=log.severity)
        sev_cell.font = Font(color=severity_colors.get(log.severity, "FFFFFF"), bold=True)
        ws.append([
            log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            log.event_type,
            sev_cell,
            _formula_safe(log.actor),
            _formula_safe(log.device_name),
            _formula_safe(log.ip_address),
            _formula_safe(log.details),
        ])

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    return StreamingResponse(
        buf,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={brand_slug()}-logs-{datetime.utcnow().strftime('%Y%m%d')}.xlsx"},
    )
