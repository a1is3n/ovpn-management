import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # App General
    APP_NAME: str = "OpenVPN Management Portal"
    # Name shown in the UI, e-mails, the PWA manifest and the 2FA issuer.
    # The SPA reads it from index.html, which main.py fills in when serving it,
    # so changing it needs a restart, not a rebuild.
    BRAND_NAME: str = os.getenv("BRAND_NAME", "VPN Panel")
    ENV_MODE: str = os.getenv("ENV_MODE", "SIMULATION")  # "SIMULATION" or "PRODUCTION"

    # DB
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./ovpn_management.db")

    # Auth
    JWT_SECRET: str = os.getenv("JWT_SECRET", "super_secret_jwt_hash_key_change_me_in_production_12345")
    JWT_ALGORITHM: str = "HS256"
    # 8h: short enough to limit a stolen token's window, long enough for a work
    # day. 2FA + 'remember this device' (30d trust token) cover re-auth friction.
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "480"))

    # Initial Admin
    ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "admin123")

    # OpenVPN configuration
    OPENVPN_CONFIG_DIR: str = os.getenv("OPENVPN_CONFIG_DIR", "/etc/openvpn")
    OPENVPN_CCD_DIR: str = os.getenv("OPENVPN_CCD_DIR", "/etc/openvpn/ccd")
    OPENVPN_PUSH_ROUTES_FILE: str = os.getenv("OPENVPN_PUSH_ROUTES_FILE", "/etc/openvpn/panel/push-routes.conf")
    OPENVPN_SUBNET: str = os.getenv("OPENVPN_SUBNET", "10.9.0.0/24")
    OPENVPN_PORT: int = int(os.getenv("OPENVPN_PORT", "1194"))
    OPENVPN_PROTO: str = os.getenv("OPENVPN_PROTO", "udp")
    OPENVPN_ENDPOINT: str = os.getenv("OPENVPN_ENDPOINT", "")
    OPENVPN_MANAGEMENT_PORT: int = int(os.getenv("OPENVPN_MANAGEMENT_PORT", "7505"))
    OPENVPN_MANAGEMENT_HOST: str = os.getenv("OPENVPN_MANAGEMENT_HOST", "127.0.0.1")

    # nftables table name. Kept separate from the WireGuard panel's "filter"
    # table so both panels can manage their own forward chain on the same host
    # without flushing each other's rules.
    NFT_TABLE: str = os.getenv("NFT_TABLE", "ovpn_filter")

    # CORS
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:4173")

    # Device limit
    MAX_DEVICES_PER_USER: int = int(os.getenv("MAX_DEVICES_PER_USER", "5"))

    # Calendar timezone for the daily usage rollup (vpn_daily_usage.usage_date).
    # Everything else is stored in UTC, but "günlük kullanım" has to line up with
    # the day the admin sees on screen: with UTC buckets every connection between
    # 00:00 and 03:00 local landed on the PREVIOUS day's report.
    # "Aynı profil iki cihazda" belirtisi: cihaz kısa sürede üst üste yeniden
    # bağlanıyorsa (her bağlantı diğerini düşürür) Loglar'a bir uyarı düşer.
    RECONNECT_ALERT_COUNT: int = int(os.getenv("RECONNECT_ALERT_COUNT", "5"))
    RECONNECT_ALERT_WINDOW_MINUTES: int = int(os.getenv("RECONNECT_ALERT_WINDOW_MINUTES", "10"))
    RECONNECT_ALERT_COOLDOWN_MINUTES: int = int(os.getenv("RECONNECT_ALERT_COOLDOWN_MINUTES", "60"))

    # IP havuzu doluluk uyarısı: havuz tükendiğinde yeni cihaz AÇILAMAZ, bu
    # yüzden eşiği geçtiği an haber verilir. Saatlik kontrol, günde bir uyarı;
    # havuz eşiğin altına düşerse sayaç sıfırlanır (yer açıp yeniden dolduran
    # bir sonraki seferde yine uyarı alsın).
    IP_POOL_ALERT_PERCENT: int = int(os.getenv("IP_POOL_ALERT_PERCENT", "80"))
    IP_POOL_ALERT_COOLDOWN_HOURS: int = int(os.getenv("IP_POOL_ALERT_COOLDOWN_HOURS", "24"))

    # VPN oturum olaylarının (bağlandı/ayrıldı) ayrıca gönderileceği syslog
    # adresi, "host:port". Boş → kapalı. Container network_mode: host olduğu
    # için 127.0.0.1 host'un rsyslog'udur; o da Graylog'a iletir.
    SYSLOG_TARGET: str = os.getenv("SYSLOG_TARGET", "")

    REPORT_TIMEZONE: str = os.getenv("REPORT_TIMEZONE", "Europe/Istanbul")

    # VPN client config defaults
    VPN_DNS_SERVERS: str = os.getenv("VPN_DNS_SERVERS", "1.1.1.1, 8.8.8.8")

    # Optional SMTP seed
    SMTP_HOST: str = os.getenv("SMTP_HOST", "")
    SMTP_PORT: str = os.getenv("SMTP_PORT", "587")
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "")
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_SENDER: str = os.getenv("SMTP_SENDER", "")
    PORTAL_URL: str = os.getenv("PORTAL_URL", "")

    class Config:
        case_sensitive = True

settings = Settings()


def brand_slug() -> str:
    """BRAND_NAME as a file-name prefix: 'Acme VPN' → 'acme-vpn'."""
    import re
    return re.sub(r"[^a-z0-9]+", "-", settings.BRAND_NAME.lower()).strip("-") or "vpn"
