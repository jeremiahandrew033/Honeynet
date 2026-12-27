"""Browser session transport and CSRF policy for the normal local API."""
import hashlib
import hmac
import os
from fastapi import HTTPException, Request, Response

COOKIE_NAME = "honeynet_session"
COOKIE_PATH = "/api"
COOKIE_TOKEN_PREFIX = "web."
SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS"))
LOCAL_ORIGINS = frozenset(
    f"http://{host}:{port}"
    for host in ("localhost", "127.0.0.1")
    for port in (5173, 5174, 4173)
)


def secure_cookie() -> bool:
    # Explicit deployment setting; do not trust arbitrary forwarded headers.
    return os.getenv("HONEYNET_COOKIE_SECURE") == "1" or os.getenv("HONEYNET_WEB_ORIGIN", "").startswith("https://")


def check_browser_origin(request: Request) -> None:
    """Reject untrusted browser origins, including same-site different origins."""
    origin = request.headers.get("origin")
    fetch_site = request.headers.get("sec-fetch-site")
    allowed = set(LOCAL_ORIGINS)
    ui_port = os.getenv("HONEYNET_UI_PORT", "").strip()
    if ui_port.isdigit() and 1 <= int(ui_port) <= 65535:
        allowed.add(f"http://127.0.0.1:{ui_port}")
        allowed.add(f"http://localhost:{ui_port}")
    configured = os.getenv("HONEYNET_WEB_ORIGIN")
    if configured:
        allowed = {configured}
    if (origin is not None and origin not in allowed) or fetch_site == "cross-site":
        raise HTTPException(status_code=403, detail="Untrusted request origin.")
    # Browsers send Origin on these JSON POSTs; reject origin-less browser writes.
    if fetch_site is not None and origin is None and request.method not in SAFE_METHODS:
        raise HTTPException(status_code=403, detail="Request origin required.")


def csrf_token(session: str) -> str:
    """Derive a domain-separated, session-bound proof; never expose the session."""
    return hmac.new(session.encode("utf-8"), b"honeynet-csrf-v1", hashlib.sha256).hexdigest()


def require_csrf(request: Request, session: str) -> None:
    check_browser_origin(request)
    proof = request.headers.get("x-csrf-token", "")
    if len(proof) != 64 or not proof.isascii() or not hmac.compare_digest(proof, csrf_token(session)):
        raise HTTPException(status_code=403, detail="Invalid CSRF proof. Sign in again.")


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(COOKIE_NAME, token, path=COOKIE_PATH, httponly=True,
                        secure=secure_cookie(), samesite="strict")


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path=COOKIE_PATH, httponly=True,
                           secure=secure_cookie(), samesite="strict")
