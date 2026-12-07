"""Request-size cap and browser security headers, as pure ASGI middleware."""

# Largest legitimate body is the settings form carrying a CA chain and the
# TLS-auth key (a few KB). Anything near this limit is not a panel request; the
# login and password-reset endpoints take no credentials to reach, so without a
# cap they accepted megabytes of junk per call.
MAX_BODY_BYTES = 256 * 1024

_SECURITY_HEADERS = [
    (b"x-frame-options", b"DENY"),
    (b"x-content-type-options", b"nosniff"),
    # Reset links carry their token in the query string; never hand the URL to
    # another origin (the page loads fonts from one).
    (b"referrer-policy", b"no-referrer"),
    (b"strict-transport-security", b"max-age=31536000"),
    # No script-src: the log PDF export writes an inline script into a new
    # window, which a script policy would block. These directives cost nothing.
    (b"content-security-policy",
     b"frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"),
]


async def _too_large(send) -> None:
    body = b'{"detail":"Istek govdesi cok buyuk"}'
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class HardeningMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                present = {k.lower() for k, _ in message.get("headers", [])}
                message["headers"] = list(message.get("headers", [])) + [
                    h for h in _SECURITY_HEADERS if h[0] not in present]
            await send(message)

        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None:
            # The server enforces that the body matches a declared length.
            if not declared.isdigit() or int(declared) > MAX_BODY_BYTES:
                return await _too_large(send_with_headers)
            return await self.app(scope, receive, send_with_headers)
        if scope["method"] in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send_with_headers)

        # No declared length (chunked): read up to the cap, then replay.
        chunks, size, more = [], 0, True
        while more:
            message = await receive()
            if message["type"] != "http.request":
                return
            chunks.append(message.get("body", b""))
            size += len(chunks[-1])
            more = message.get("more_body", False)
            if size > MAX_BODY_BYTES:
                return await _too_large(send_with_headers)
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send_with_headers)
