"""Bound REST input before JSON decoding, authentication or database work."""
import asyncio

from starlette.responses import JSONResponse


MAX_API_BODY_BYTES = 64 * 1024
MAX_QUERY_BYTES = 4096
MAX_BODY_SECONDS = 10


class RequestResourceLimits:
    """ASGI guard for both declared and streamed request bodies.

    Keep at most the body budget in application-owned memory; network/proxy
    buffering and connection concurrency require separate deployment limits.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return

        async def reject(code, detail):
            await JSONResponse({"detail": detail}, status_code=code)(scope, receive, send)

        if len(scope.get("query_string", b"")) > MAX_QUERY_BYTES:
            await reject(414, "Query string too large.")
            return

        lengths = [value for name, value in scope.get("headers", [])
                   if name.lower() == b"content-length"]
        if lengths:
            if len(lengths) != 1 or not lengths[0].isdigit() or len(lengths[0]) > 20:
                await reject(400, "Invalid content length.")
                return
            if int(lengths[0]) > MAX_API_BODY_BYTES:
                await reject(413, "Request body too large.")
                return

        body = bytearray()

        async def collect():
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return "disconnected"
                chunk = message.get("body", b"")
                if len(chunk) > MAX_API_BODY_BYTES - len(body):
                    return "oversized"
                body.extend(chunk)
                if not message.get("more_body", False):
                    return "complete"

        try:
            outcome = await asyncio.wait_for(collect(), timeout=MAX_BODY_SECONDS)
        except TimeoutError:
            await reject(408, "Request body timeout.")
            return
        if outcome == "disconnected":
            return
        if outcome == "oversized":
            await reject(413, "Request body too large.")
            return
        if lengths and len(body) != int(lengths[0]):
            await reject(400, "Invalid content length.")
            return

        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
