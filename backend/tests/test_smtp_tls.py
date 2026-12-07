"""SMTP TLS enforcement: a server without STARTTLS must never receive a login.

_smtp_send previously fell back to a cleartext login when the server didn't
advertise STARTTLS — the password would go over the wire in the clear on every
email, silently. Now that case is refused with a clear error.
"""
import pytest

from backend.app.services import mail_service


class _FakeSMTP:
    """Minimal smtplib.SMTP stand-in; `extns` controls advertised extensions."""
    instances: list = []

    extns: set = set()

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port = host, port
        self.context = context
        self.calls: list[str] = []
        _FakeSMTP.instances.append(self)

    def ehlo(self):
        self.calls.append("ehlo")

    def has_extn(self, name):
        return name in self.extns

    def starttls(self, context=None):
        self.context = context
        self.calls.append("starttls")

    def login(self, username, password):
        self.calls.append("login")

    def sendmail(self, sender, recipient, body):
        self.calls.append("sendmail")

    def quit(self):
        self.calls.append("quit")


class _Msg:
    def as_string(self):
        return "msg"


@pytest.fixture(autouse=True)
def _reset_fake():
    _FakeSMTP.instances = []
    yield


def test_no_starttls_refuses_login(monkeypatch):
    _FakeSMTP.extns = set()  # server does NOT advertise STARTTLS
    monkeypatch.setattr(mail_service.smtplib, "SMTP", _FakeSMTP)

    with pytest.raises(RuntimeError, match="STARTTLS desteklemiyor"):
        mail_service._smtp_send("mail.test", 587, "u", "secret", "s@t", "r@t", _Msg())

    server = _FakeSMTP.instances[0]
    assert "login" not in server.calls  # the password never left the process
    assert "quit" in server.calls      # connection was closed cleanly


def test_starttls_upgrades_before_login(monkeypatch):
    _FakeSMTP.extns = {"STARTTLS"}
    monkeypatch.setattr(mail_service.smtplib, "SMTP", _FakeSMTP)

    mail_service._smtp_send("mail.test", 587, "u", "secret", "s@t", "r@t", _Msg())

    server = _FakeSMTP.instances[0]
    assert server.calls.index("starttls") < server.calls.index("login")
    assert "sendmail" in server.calls


def test_port_465_uses_implicit_tls(monkeypatch):
    _FakeSMTP.extns = set()  # SMTPS needs no STARTTLS
    monkeypatch.setattr(mail_service.smtplib, "SMTP_SSL", _FakeSMTP)

    mail_service._smtp_send("mail.test", 465, "u", "secret", "s@t", "r@t", _Msg())

    server = _FakeSMTP.instances[0]
    assert "starttls" not in server.calls
    assert "login" in server.calls and "sendmail" in server.calls


@pytest.mark.parametrize("port,cls", [(587, "SMTP"), (465, "SMTP_SSL")])
def test_server_certificate_is_verified(monkeypatch, port, cls):
    """smtplib verifies nothing unless handed a context; ours must check both
    the certificate chain and the hostname."""
    import ssl
    _FakeSMTP.extns = {"STARTTLS"}
    monkeypatch.setattr(mail_service.smtplib, cls, _FakeSMTP)

    mail_service._smtp_send("mail.test", port, "u", "secret", "s@t", "r@t", _Msg())

    ctx = _FakeSMTP.instances[0].context
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
