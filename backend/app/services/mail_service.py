import smtplib
import ssl
from html import escape
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from sqlalchemy.orm import Session
from backend.app.config import settings
from backend.app.models import SystemSetting


def send_in_background(send, *args) -> None:
    """Run a ``send_*_email(db, ...)`` helper after the response has gone out.

    For the unauthenticated reset requests: sending inline made the reply for
    a registered name/address seconds slower than for an unknown one (an
    enumeration oracle) and held the event loop for the whole SMTP exchange.
    The request's own session is closed by then, so this opens its own.
    """
    from backend.app.database import SessionLocal
    db = SessionLocal()
    try:
        send(db, *args)
    except Exception as e:
        print(f"[Mail] Arka planda e-posta gönderilemedi: {e}")
    finally:
        db.close()


def _parse_smtp_port(value) -> int:
    raw = str(value or "").strip()
    if not raw:
        return 587
    port = int(raw)
    if port < 1 or port > 65535:
        raise ValueError("SMTP port must be between 1 and 65535")
    return port


def _html(value) -> str:
    return escape(str(value or ""), quote=True)


def _smtp_send(host: str, port: int, username: str, password: str,
               sender: str, recipient: str, msg) -> None:
    """Send a message over an encrypted channel. TLS is mandatory.

    Port 465 → implicit TLS (SMTPS). Any other port → STARTTLS, and if the
    server doesn't advertise it the send is REFUSED — logging in would put the
    SMTP password on the wire in cleartext, silently, on every email.

    Raises on failure so callers can decide how to report it.
    """
    # Default context = certificate + hostname verification. smtplib's own
    # default verifies nothing, so anyone on the path could present any
    # certificate and read the SMTP password and every passcode mailed out.
    context = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
        server.ehlo()
    else:
        server = smtplib.SMTP(host, port, timeout=10)
        server.ehlo()
        if not server.has_extn("STARTTLS"):
            server.quit()
            raise RuntimeError(
                f"SMTP sunucusu ({host}:{port}) STARTTLS desteklemiyor — şifre düz metin "
                "gönderilemez. TLS destekleyen bir port (587/465) veya sunucu kullanın."
            )
        server.starttls(context=context)
        server.ehlo()
    try:
        server.login(username, password)
        server.sendmail(sender, recipient, msg.as_string())
    finally:
        server.quit()

def get_smtp_settings(db: Session) -> dict:
    settings = db.query(SystemSetting).all()
    config = {s.key: s.value for s in settings}
    return {
        "host": config.get("smtp_host"),
        "port": _parse_smtp_port(config.get("smtp_port")),
        "username": config.get("smtp_username"),
        "password": config.get("smtp_password"),
        "sender": config.get("smtp_sender"),
        "portal_url": config.get("portal_url", "http://localhost:8001/portal")
    }

def is_smtp_configured(db: Session) -> bool:
    try:
        config = get_smtp_settings(db)
    except (TypeError, ValueError):
        return False
    return all([config["host"], config["username"], config["password"], config["sender"]])

def send_portal_credentials_email(db: Session, peer_name: str, recipient_email: str, passcode: str) -> bool:
    if not is_smtp_configured(db):
        print("[Mailer] SMTP is not configured. Email will not be sent.")
        return False
        
    config = get_smtp_settings(db)
    portal_url_html = _html(config["portal_url"])
    recipient_email_html = _html(recipient_email)
    passcode_html = _html(passcode)
    
    plain_body = f"""{settings.BRAND_NAME} OpenVPN Baglanti Davetiyesi

Merhaba,

{settings.BRAND_NAME} portal hesabiniz hazirlandi. Portal adresi:
{config["portal_url"]}

E-posta: {recipient_email}
Gecis Kodu: {passcode}

Portala e-posta adresiniz ve gecis kodunuz ile giris yapin. Size tanimlanan
cihazlarin .ovpn dosyalarini indirebilirsiniz. Admininiz izin verdiyse portaldan
yeni cihaz ekleyebilir veya cihaz silebilirsiniz.

Baglanirken OpenVPN kullanici adi olarak cihaz kullanici adinizi
(device_username), sifre olarak bu gecis kodunu kullanin.

Bu e-posta otomatik olarak gonderilmistir. Lutfen yanitlamayiniz.
"""

    # Email-client-safe HTML: table layout, solid colors, and a visible fallback
    # URL because Thunderbird/dark-mode clients may rewrite gradients or link colors.
    html_body = f"""
    <!doctype html>
    <html lang="tr">
      <head>
        <meta charset="utf-8">
        <meta name="color-scheme" content="light dark">
        <meta name="supported-color-schemes" content="light dark">
      </head>
      <body style="margin:0; padding:0; background-color:#0f172a; color:#e5e7eb;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#0f172a" style="background-color:#0f172a; margin:0; padding:24px 12px;">
          <tr>
            <td align="center">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:620px; background-color:#111827; border:1px solid #243044; border-radius:16px; overflow:hidden;" bgcolor="#111827">
                <tr>
                  <td align="center" style="padding:34px 34px 22px 34px; border-bottom:1px solid #243044;">
                    <div style="font-family:Arial, Helvetica, sans-serif; font-size:28px; line-height:34px; font-weight:700; color:#ffffff;">
                      <span style="color:#38bdf8;">&#128737;</span> {_html(settings.BRAND_NAME)} Gateway
                    </div>
                    <div style="font-family:Arial, Helvetica, sans-serif; font-size:15px; line-height:22px; color:#cbd5e1; margin-top:8px;">
                      Yeni OpenVPN Bağlantı Davetiyeniz
                    </div>
                  </td>
                </tr>

                <tr>
                  <td style="padding:30px 34px 8px 34px; font-family:Arial, Helvetica, sans-serif; font-size:16px; line-height:25px; color:#f8fafc;">
                    <p style="margin:0 0 16px 0;">Merhaba,</p>
                    <p style="margin:0 0 24px 0;">Güvenli ağımıza erişmeniz için adınıza bir <strong>OpenVPN</strong> portal hesabı tanımlanmıştır. Aşağıdaki geçiş kodu ile portala giriş yapıp size tanımlanan cihazların bağlantı dosyalarını (.ovpn) indirebilirsiniz.</p>

                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#0b1220" style="background-color:#0b1220; border:1px solid #263449; border-radius:12px; margin:0 0 26px 0;">
                      <tr>
                        <td colspan="2" style="padding:18px 20px 10px 20px; font-family:Arial, Helvetica, sans-serif; font-size:13px; line-height:18px; color:#93c5fd; font-weight:700; text-transform:uppercase;">
                          Portal Giriş Bilgileriniz
                        </td>
                      </tr>
                      <tr>
                        <td style="padding:10px 20px; font-family:Arial, Helvetica, sans-serif; font-size:14px; color:#cbd5e1; border-top:1px solid #1f2a3d;">E-posta</td>
                        <td align="right" style="padding:10px 20px; font-family:Arial, Helvetica, sans-serif; font-size:14px; color:#ffffff; font-weight:700; border-top:1px solid #1f2a3d; word-break:break-all;">{recipient_email_html}</td>
                      </tr>
                      <tr>
                        <td style="padding:10px 20px 18px 20px; font-family:Arial, Helvetica, sans-serif; font-size:14px; color:#cbd5e1; border-top:1px solid #1f2a3d;">Geçiş Kodu</td>
                        <td align="right" style="padding:10px 20px 18px 20px; border-top:1px solid #1f2a3d;">
                          <span style="display:inline-block; background-color:#020617; border:1px solid #334155; border-radius:6px; color:#67e8f9; font-family:Consolas, Monaco, monospace; font-size:16px; font-weight:700; letter-spacing:0.4px; padding:7px 10px;">{passcode_html}</span>
                        </td>
                      </tr>
                    </table>

                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin:0 0 26px 0;">
                      <tr>
                        <td align="center">
                          <a href="{portal_url_html}" bgcolor="#0284c7" style="background-color:#0284c7; border:2px solid #38bdf8; border-radius:10px; color:#ffffff; display:inline-block; font-family:Arial, Helvetica, sans-serif; font-size:16px; font-weight:700; line-height:20px; padding:15px 28px; text-align:center; text-decoration:none;">
                            VPN Portalı'na Giriş Yap
                          </a>
                        </td>
                      </tr>
                      <tr>
                        <td align="center" style="padding-top:12px; font-family:Arial, Helvetica, sans-serif; font-size:12px; line-height:18px; color:#94a3b8;">
                          Buton görünmüyorsa bu adresi tarayıcıya yapıştırın:<br>
                          <a href="{portal_url_html}" style="color:#7dd3fc; text-decoration:underline; word-break:break-all;">{portal_url_html}</a>
                        </td>
                      </tr>
                    </table>

                    <div style="font-family:Arial, Helvetica, sans-serif; font-size:16px; font-weight:700; color:#ffffff; padding-bottom:8px; border-bottom:1px solid #243044;">Kurulum Adımları</div>
                    <ol style="margin:14px 0 0 22px; padding:0; color:#dbeafe; font-family:Arial, Helvetica, sans-serif; font-size:14px; line-height:23px;">
                      <li style="margin-bottom:7px;">Yukarıdaki <strong>VPN Portalı'na Giriş Yap</strong> butonuna tıklayın.</li>
                      <li style="margin-bottom:7px;"><strong>E-posta</strong> adresiniz ve yukarıdaki <strong>Geçiş Kodu</strong> ile portala giriş yapın.</li>
                      <li style="margin-bottom:7px;">Size tanımlanan cihazı seçin. Admininiz izin verdiyse portaldan yeni cihaz da ekleyebilirsiniz.</li>
                      <li style="margin-bottom:7px;"><strong>.ovpn</strong> dosyasını indirin veya platformunuza uygun <strong>kurulum paketini (ZIP)</strong> alın.</li>
                      <li style="margin-bottom:0;">Bağlanırken <strong>kullanıcı adı</strong> = cihaz kullanıcı adınız (device_username), <strong>şifre</strong> = bu geçiş kodudur.</li>
                    </ol>
                  </td>
                </tr>

                <tr>
                  <td align="center" style="padding:24px 34px 30px 34px; font-family:Arial, Helvetica, sans-serif; font-size:12px; line-height:18px; color:#94a3b8; border-top:1px solid #243044;">
                    <div style="margin-bottom:6px;"><strong style="color:#bae6fd;">Güvenlik:</strong> Geçiş kodunuzu kimseyle paylaşmayın. Kodunuzu unutursanız portaldan yeni kod talep edebilirsiniz.</div>
                    <div>Bu e-posta otomatik olarak gönderilmiştir. Lütfen yanıtlamayınız.</div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </body>
    </html>
    """

    # Create message
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"🛡️ {settings.BRAND_NAME} OpenVPN Bağlantı Davetiyeniz"
    msg["From"] = config["sender"]
    msg["To"] = recipient_email
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        _smtp_send(config["host"], config["port"], config["username"], config["password"],
                   config["sender"], recipient_email, msg)
        print(f"[Mailer] Successfully sent credentials email to {recipient_email}")
        return True
    except Exception as e:
        print(f"[Mailer] Failed to send email to {recipient_email}: {e}")
        return False

def public_base_url(db: Session) -> str:
    """Scheme+host of the configured `portal_url` setting ('' if unset/relative).

    Emailed links must be absolute — a relative link isn't clickable in a mail
    client, so callers skip minting a token when this is empty.
    """
    import re
    row = db.query(SystemSetting).filter(SystemSetting.key == "portal_url").first()
    m = re.match(r"(https?://[^/]+)", (row.value or "") if row else "")
    return m.group(1) if m else ""


def send_portal_reset_link_email(db: Session, recipient_email: str, confirm_url: str) -> bool:
    """Send the confirm-to-rotate link for a self-service passcode reset.

    The passcode is NOT changed by the request itself — only by clicking through
    and confirming — so a stranger who knows the address can't knock the user
    off the VPN (the passcode is also the VPN password).
    """
    if not is_smtp_configured(db):
        return False
    config = get_smtp_settings(db)
    url_html = _html(confirm_url)
    html_body = f"""
    <html><body style="background:#090d16;color:#f3f4f6;font-family:sans-serif;padding:2rem;margin:0;">
      <div style="max-width:560px;margin:0 auto;background:#111827;border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:2.5rem;">
        <h1 style="color:#06b6d4;font-size:1.5rem;margin:0 0 1rem 0;">🛡️ {_html(settings.BRAND_NAME)} — Yeni Geçiş Kodu</h1>
        <p style="color:#9ca3af;margin:0 0 1.5rem 0;">VPN portalı için yeni bir geçiş kodu talep edildi. Yeni kodu oluşturmak için aşağıdaki bağlantıyı açıp onaylayın.</p>
        <div style="text-align:center;margin-bottom:2rem;">
          <a href="{url_html}" style="display:inline-block;background:linear-gradient(135deg,#06b6d4,#0891b2);color:#090d16;font-weight:700;text-decoration:none;padding:0.85rem 2rem;border-radius:10px;font-size:0.95rem;">
            Yeni Geçiş Kodu Oluştur
          </a>
        </div>
        <p style="color:#6b7280;font-size:0.8rem;">Bu bağlantı 30 dakika geçerlidir. Talepte bulunmadıysanız bu e-postayı görmezden gelin — mevcut geçiş kodunuz ve VPN bağlantınız çalışmaya devam eder.</p>
      </div>
    </body></html>
    """
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"🛡️ {settings.BRAND_NAME} — Geçiş Kodu Yenileme"
    msg["From"] = config["sender"]
    msg["To"] = recipient_email
    msg.attach(MIMEText(html_body, "html"))
    try:
        _smtp_send(config["host"], config["port"], config["username"], config["password"],
                   config["sender"], recipient_email, msg)
        return True
    except Exception as e:
        print(f"[Mailer] Portal reset link email failed: {e}")
        return False


def send_admin_reset_email(db: Session, admin_email: str, reset_url: str) -> bool:
    """Send password reset link to an admin user."""
    if not is_smtp_configured(db):
        return False
    config = get_smtp_settings(db)
    reset_url_html = _html(reset_url)

    html_body = f"""
    <html><body style="background:#090d16;color:#f3f4f6;font-family:sans-serif;padding:2rem;margin:0;">
      <div style="max-width:560px;margin:0 auto;background:#111827;border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:2.5rem;">
        <h1 style="color:#06b6d4;font-size:1.5rem;margin:0 0 1rem 0;">🛡️ {_html(settings.BRAND_NAME)} — Şifre Sıfırlama</h1>
        <p style="color:#9ca3af;margin:0 0 1.5rem 0;">Yönetici paneliniz için şifre sıfırlama talebinde bulundunuz.</p>
        <div style="text-align:center;margin-bottom:2rem;">
          <a href="{reset_url_html}" style="display:inline-block;background:linear-gradient(135deg,#06b6d4,#0891b2);color:#090d16;font-weight:700;text-decoration:none;padding:0.85rem 2rem;border-radius:10px;font-size:0.95rem;">
            Şifremi Sıfırla
          </a>
        </div>
        <p style="color:#6b7280;font-size:0.8rem;">Bu bağlantı 30 dakika geçerlidir. Talepte bulunmadıysanız bu e-postayı görmezden gelin.</p>
      </div>
    </body></html>
    """
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"🛡️ {settings.BRAND_NAME} Admin — Şifre Sıfırlama"
    msg["From"] = config["sender"]
    msg["To"] = admin_email
    msg.attach(MIMEText(html_body, "html"))
    try:
        _smtp_send(config["host"], config["port"], config["username"], config["password"],
                   config["sender"], admin_email, msg)
        return True
    except Exception as e:
        print(f"[Mailer] Admin reset email failed: {e}")
        return False


def send_test_email(smtp_config: dict, test_recipient: str) -> bool:
    host = smtp_config.get("smtp_host")
    port = _parse_smtp_port(smtp_config.get("smtp_port"))
    username = smtp_config.get("smtp_username")
    password = smtp_config.get("smtp_password")
    sender = smtp_config.get("smtp_sender")
    host_html = _html(host)
    sender_html = _html(sender)
    test_recipient_html = _html(test_recipient)
    
    # No external <link>/font fetch: an email that pulls a remote stylesheet
    # leaks the recipient's IP and open-time to a third party on every read.
    html_body = f"""
    <html>
      <body style="background-color: #090d16; color: #f3f4f6; font-family: sans-serif; padding: 2rem; margin: 0;">
        <div style="max-width: 600px; margin: 0 auto; background: #111827; border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 16px; padding: 2.5rem; text-align: center; box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.4);">
          <h1 style="color: #06b6d4; margin: 0 0 1rem 0; font-family: 'Outfit', sans-serif;">⚡ {_html(settings.BRAND_NAME)} SMTP Testi</h1>
          <p style="font-size: 1.1rem; margin-bottom: 2rem; color: #9ca3af;">SMTP ayarlarınız başarıyla doğrulandı ve bağlantı kuruldu!</p>
          <div style="background: rgba(0,0,0,0.2); padding: 1.25rem; border-radius: 8px; font-family: monospace; font-size: 0.9rem; color: #f3f4f6; text-align: left; display: inline-block; border: 1px solid rgba(255,255,255,0.05);">
            <strong>Sunucu:</strong> {host_html}:{port}<br/>
            <strong>Gönderen:</strong> {sender_html}<br/>
            <strong>Alıcı:</strong> {test_recipient_html}
          </div>
          <p style="color: #6b7280; font-size: 0.8rem; margin-top: 2rem;">Bu e-posta SMTP test işlemini tamamlamak için gönderilmiştir.</p>
        </div>
      </body>
    </html>
    """
    
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"🛡️ {settings.BRAND_NAME} SMTP Test E-postası"
    msg["From"] = sender
    msg["To"] = test_recipient
    msg.attach(MIMEText(html_body, "html"))

    try:
        _smtp_send(host, port, username, password, sender, test_recipient, msg)
        return True
    except Exception as e:
        print(f"[Mailer] Test email failed to {test_recipient}: {e}")
        raise e
