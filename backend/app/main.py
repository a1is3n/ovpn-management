import html
import os
import ipaddress
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse, Response, JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import inspect as sa_inspect
from contextlib import asynccontextmanager
from alembic.config import Config as AlembicConfig
from alembic import command as alembic_command

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from backend.app.config import settings
from backend.app.http_hardening import HardeningMiddleware
from backend.app.database import engine, SessionLocal
from backend.app.models import AdminUser, Group, SystemSetting
from backend.app.auth import get_password_hash
from backend.app.routers import admin_auth, users, groups, connections, portal, logs
from backend.app.routers import settings as settings_router
from backend.app.services import stats_poller, nft_manager, openvpn_manager, device_lifecycle, client_config
from backend.app.services.log_service import get_client_ip as _get_client_ip

_WEAK_JWT_SECRET = "super_secret_jwt_hash_key_change_me_in_production_12345"


def host_path_problems() -> list[str]:
    """What is missing or unusable among the /etc/openvpn paths the panel uses."""
    problems = []
    for label, d in (("OPENVPN_CCD_DIR", settings.OPENVPN_CCD_DIR),
                     ("push-routes dizini", os.path.dirname(settings.OPENVPN_PUSH_ROUTES_FILE))):
        if not os.path.isdir(d):
            problems.append(f"{label} '{d}' mevcut değil — yazma işlemleri başarısız olacak.")
        elif not os.access(d, os.W_OK):
            problems.append(f"{label} '{d}' yazılamıyor — izinleri kontrol edin.")
    for name in ("ca.crt", "ta.key"):
        p = os.path.join(settings.OPENVPN_CONFIG_DIR, name)
        if not os.access(p, os.R_OK):
            problems.append(f"'{p}' okunamıyor — .ovpn profilleri Ayarlar'daki değeri kullanır, o da boşsa eksik çıkar.")
    return problems


def _validate_startup_secrets() -> None:
    """Fail production startup when JWT signing is unsafe."""
    weak = settings.JWT_SECRET == _WEAK_JWT_SECRET or len(settings.JWT_SECRET) < 32
    if not weak:
        return
    message = (
        "JWT_SECRET zayıf veya varsayılan — production'a çıkmadan önce .env içinde "
        "en az 32 karakterlik güçlü rastgele bir değer ayarlayın."
    )
    if settings.ENV_MODE == "PRODUCTION":
        raise RuntimeError(f"Güvenlik: {message}")
    print(f"[Startup] WARNING: {message}")


def _run_migrations() -> None:
    ini_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alembic.ini")
    alembic_cfg = AlembicConfig(ini_path)
    inspector = sa_inspect(engine)
    existing_tables = inspector.get_table_names()
    if existing_tables and 'alembic_version' not in existing_tables:
        print("[Startup] Existing DB without migration history — stamping as head.")
        alembic_command.stamp(alembic_cfg, "head")
    else:
        alembic_command.upgrade(alembic_cfg, "head")


def _seed_settings_from_env(db: Session) -> None:
    env_map = {
        "smtp_host":         settings.SMTP_HOST,
        "smtp_port":         settings.SMTP_PORT,
        "smtp_username":     settings.SMTP_USERNAME,
        "smtp_password":     settings.SMTP_PASSWORD,
        "smtp_sender":       settings.SMTP_SENDER,
        "portal_url":        settings.PORTAL_URL,
        "vpn_dns_servers":   settings.VPN_DNS_SERVERS,
        "openvpn_endpoint":  settings.OPENVPN_ENDPOINT,
        "openvpn_port":      str(settings.OPENVPN_PORT),
        "openvpn_proto":     settings.OPENVPN_PROTO,
    }
    seeded = []
    for key, value in env_map.items():
        if not value:
            continue
        if not db.query(SystemSetting).filter(SystemSetting.key == key).first():
            db.add(SystemSetting(key=key, value=value))
            seeded.append(key)
    if seeded:
        db.commit()
        print(f"[Startup] Seeded settings from env: {', '.join(seeded)}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ── STARTUP ──────────────────────────────────────────────────────────────
    _validate_startup_secrets()

    # Validate OPENVPN_SUBNET early — an invalid subnet makes IP allocation fail
    # at first device creation with a cryptic error instead of a clear startup warning.
    try:
        ipaddress.ip_network(settings.OPENVPN_SUBNET, strict=False)
    except ValueError:
        raise RuntimeError(
            f"Geçersiz OPENVPN_SUBNET: '{settings.OPENVPN_SUBNET}' — "
            "geçerli bir CIDR değeri girin (ör. 10.9.0.0/24)."
        )

    # Validate the host paths the panel needs — fail loudly at startup rather
    # than on the first device op. The container sees only these (see
    # docker-compose.yml volumes), so a missing mount shows up here.
    if settings.ENV_MODE == "PRODUCTION":
        for problem in host_path_problems():
            print(f"[Startup] WARNING: {problem}")

    print("[Startup] Running database migrations...")
    _run_migrations()

    # Fail-closed: never seed the FIRST admin with a weak/default password in
    # production. Only fires on an empty DB (fresh install) — existing
    # deployments already have a strong admin and pass straight through.
    _chk = SessionLocal()
    try:
        _needs_seed = _chk.query(AdminUser).first() is None
    finally:
        _chk.close()
    if _needs_seed and settings.ENV_MODE == "PRODUCTION" and (
        settings.ADMIN_PASSWORD == "admin123" or len(settings.ADMIN_PASSWORD) < 12
    ):
        raise RuntimeError(
            "Güvenlik: PRODUCTION modunda ilk admin için güçlü ADMIN_PASSWORD gerekli "
            "(en az 12 karakter ve varsayılan 'admin123' olamaz). .env dosyasını ayarlayıp yeniden başlatın."
        )

    db = SessionLocal()
    try:
        if not db.query(AdminUser).first():
            print(f"[Startup] Seeding default admin '{settings.ADMIN_USERNAME}'...")
            db.add(AdminUser(
                username=settings.ADMIN_USERNAME,
                password_hash=get_password_hash(settings.ADMIN_PASSWORD),
                role="master",
                is_active=True,
            ))
            print("[Startup] Seeding default security groups...")
            db.add(Group(name="Developers", description="Software Engineers and DevOps subnet rules"))
            db.add(Group(name="Finance", description="Accounting and corporate banking access"))
            db.add(Group(name="Marketing", description="Public relations and advertisement subnets"))
            db.commit()
    except Exception as e:
        print(f"[Startup] DB seed error: {e}")
        db.rollback()
    finally:
        db.close()

    db2 = SessionLocal()
    try:
        _seed_settings_from_env(db2)
    except Exception as e:
        print(f"[Startup] Settings seed error: {e}")
    finally:
        db2.close()

    print("[Startup] Restoring nftables firewall (atomic rebuild)...")
    db3 = SessionLocal()
    try:
        if nft_manager.rebuild_firewall(db3):
            print("[Startup] Firewall restored.")
        else:
            # Fail-closed: reject all VPN-subnet forwarding so a half-applied
            # restore can't leave stale rules granting access. The degraded flag
            # (set by rebuild_firewall) makes /api/health report 503 and the UI
            # show a banner until an admin repairs it.
            print("[Startup] CRITICAL: firewall restore FAILED — applying fail-closed emergency lockdown.")
            nft_manager.apply_emergency_lockdown()
    finally:
        db3.close()

    print("[Startup] Synchronizing push-routes.conf from settings...")
    db4 = SessionLocal()
    try:
        if not openvpn_manager.sync_push_routes_file(db4):
            print("[Startup] CRITICAL: push-routes.conf sync FAILED — panel marked degraded.")
    finally:
        db4.close()

    print("[Startup] Synchronizing OpenVPN CCD files...")
    db5 = SessionLocal()
    try:
        if not openvpn_manager.sync_devices(db5):
            print("[Startup] CRITICAL: CCD sync FAILED — panel marked degraded.")
    finally:
        db5.close()

    print("[Startup] Probing OpenVPN management interface...")
    if not openvpn_manager.probe_management():
        print("[Startup] CRITICAL: OpenVPN management probe FAILED — panel marked degraded.")

    # Warn (don't block) when no real client endpoint is configured — every
    # generated .ovpn would otherwise ship the 'VPN_SERVER_IP' placeholder and
    # fail to connect. The download endpoints also surface this in the file header.
    db6 = SessionLocal()
    try:
        if not client_config.endpoint_configured(db6):
            print("[Startup] WARNING: OpenVPN endpoint ayarlanmamış — üretilen .ovpn "
                  "profilleri 'VPN_SERVER_IP' placeholder taşır ve bağlanamaz. "
                  "Ayarlar → OpenVPN Endpoint alanını doldurun.")
    finally:
        db6.close()

    stats_poller.cleanup_old_snapshots()
    stats_poller.cleanup_old_logs()
    stats_poller.cleanup_expired_tokens()
    print("[Startup] Launching background traffic poller...")
    stats_poller.start_poller()

    yield

    # ── SHUTDOWN ─────────────────────────────────────────────────────────────
    print("[Shutdown] Stopping background traffic poller...")
    stats_poller.stop_poller()
    print("[Shutdown] Clean exit complete.")


limiter = Limiter(key_func=_get_client_ip)

app = FastAPI(
    title=settings.APP_NAME,
    description="Enterprise-grade OpenVPN Management Panel API",
    version="1.0.0",
    lifespan=lifespan,
    # The panel is reachable from the internet; the interactive docs and the
    # schema handed every route and field name to anyone who asked.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(HardeningMiddleware)

_cors_origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(admin_auth.router)
app.include_router(users.router)
app.include_router(groups.router)
app.include_router(connections.router)
app.include_router(portal.router)
app.include_router(settings_router.router)
app.include_router(logs.router)


@app.get("/api/health")
async def health():
    """Liveness + host enforcement health.

    Returns 503 when firewall, global route push, CCD or management state is
    degraded so the docker healthcheck and external monitors surface host drift.
    The SPA at '/' stays 200 so the panel — and the repair action — remain
    reachable.

    This endpoint is UNAUTHENTICATED, so it exposes only the boolean degraded
    flag — never the human-readable reasons, which can contain CCD paths and
    device usernames. Admins read the full detail via /api/admin/firewall-status.
    """
    status = device_lifecycle.host_status()
    if status["degraded"]:
        return JSONResponse(status_code=503, content={"status": "degraded"})
    return {"status": "ok"}


# Static files — guard on assets/ (only present after Vite build)
static_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")
assets_dir = os.path.join(static_dir, "assets")
icons_dir = os.path.join(static_dir, "icons")

if os.path.exists(icons_dir):
    app.mount("/icons", StaticFiles(directory=icons_dir), name="icons")


@app.get("/manifest.json")
async def web_manifest():
    """PWA manifest, built here so its name follows BRAND_NAME.

    Before this route the SPA catch-all answered /manifest.json (and
    /favicon.svg) with index.html.
    """
    return JSONResponse(
        {
            "name": settings.BRAND_NAME,
            "short_name": settings.BRAND_NAME,
            "description": f"{settings.BRAND_NAME} OpenVPN Management Panel",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "orientation": "portrait-primary",
            "background_color": "#0d1117",
            "theme_color": "#6366f1",
            "lang": "tr",
            "icons": [
                {"src": "/icons/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                {"src": "/icons/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
                {"src": "/icons/icon-192.svg", "sizes": "192x192", "type": "image/svg+xml", "purpose": "any"},
                {"src": "/icons/icon-512.svg", "sizes": "512x512", "type": "image/svg+xml", "purpose": "any maskable"},
                {"src": "/favicon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
            ],
        },
        media_type="application/manifest+json",
    )


@app.get("/favicon.svg")
async def favicon():
    path = os.path.join(static_dir, "favicon.svg")
    if not os.path.exists(path):
        return Response(status_code=404)
    return FileResponse(path, media_type="image/svg+xml")


def render_index(raw: str) -> str:
    """Fill the __BRAND_NAME__ placeholders the frontend build leaves in index.html."""
    return raw.replace("__BRAND_NAME__", html.escape(settings.BRAND_NAME, quote=True))

if os.path.exists(assets_dir):
    app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    async def serve_frontend_spa(request: Request, full_path: str):
        # Prefix match on the path segment ("api/", not "api…") so SPA routes
        # like /apidocs aren't accidentally 404'd.
        if full_path in ("api", "docs", "openapi.json") or full_path.startswith(("api/", "docs/")):
            return Response(status_code=404)
        index_file = os.path.join(static_dir, "index.html")
        if os.path.exists(index_file):
            # no-cache: revalidate on every load so deploys take effect without
            # a hard refresh (the page is ~1 KB; filled per request, so no ETag).
            # Hashed /assets files stay cacheable as-is.
            with open(index_file, encoding="utf-8") as f:
                return HTMLResponse(render_index(f.read()), headers={"Cache-Control": "no-cache"})
        return {"message": "API is online. Frontend static bundle is missing."}
else:
    @app.get("/")
    async def api_root():
        return {
            "status": "online",
            "message": "OpenVPN Management API is running. Frontend not built yet — run 'npm run build' in frontend/.",
        }
