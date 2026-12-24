"""FastAPI Multi-Operator Protected Backend with RBAC & Rate Limiting.

Security Architecture:
- Bound strictly to 127.0.0.1 (loopback only).
- Raw detector evidence is read-only through the API; analyst case state is separately writable.
- Argon2id password hashing and SHA-256 session token hashing.
- Role-Based Access Control: admin (manage operators/audit), analyst (export/investigate), viewer (read-only).
- Endpoint rate limiting on /api/auth/login to protect against brute-force attacks.
- Strict security headers & CORS policies.
"""

from collections import defaultdict
import json
import asyncio
import os
from fastapi.responses import StreamingResponse
from pathlib import Path
import time
from time import monotonic as rate_clock
import secrets
import sqlite3
import pyotp
from threading import Lock
from typing import Any, Callable, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from config import DB_PATH, MODEL_PATH, DEMO_MODE, DEMO_USERNAMES
from src.demo_data import demo_accounts
from src.live_lab import current_run
from database import get_connection, init_db, auth_db_path, init_auth_db
from src.auth import (
    authenticate_operator,
    enrollment_required,
    create_operator,
    hash_password,
    create_session,
    has_permission,
    hash_token,
    log_audit_event,
    revoke_session,
    validate_session,
)
from src.dashboard_data import (
    check_database_status,
    get_alerts,
    get_attacker_summary,
    get_event_type_distribution,
    get_live_events,
    get_overview_metrics,
    get_session_detail,
    get_session_events,
    get_sessions,
    get_sessions_timeline,
    get_system_health,
)
from src.ml.classifier import get_model_metadata_path
from src.ml.artifact_security import verified_model_bytes
from src.ml.drift import monitor_distribution
from src.ioc_detection import normalize_indicator
from src import dashboard_review as review
from src.soc_operations import CaseAction, PolicyChange, list_cases, case_detail, apply_action, policy, change_policy
from contextlib import closing
from src.export_security import EXPORT_FIELDS, MAX_EXPORT_ROWS, ExportTooLarge, serialize_export
from src.totp_crypto import TotpStorageError, encrypt_for_operator
from src.totp_setup import provisioning_qr
from src.mfa import matching_totp_step, consume_totp_step, replace_recovery_codes, clear_factor_state
from src.request_limits import RequestResourceLimits
from src.web_session import (
    COOKIE_NAME, COOKIE_TOKEN_PREFIX, SAFE_METHODS, check_browser_origin,
    csrf_token, require_csrf, set_session_cookie, clear_session_cookie,
)

app = FastAPI(
    title="Intelligent Honeypot SOC API",
    description="Multi-Operator Role-Based REST API for the Honeynet Console",
    version="2.0.0",
)

# CORS: Restricted strictly to the local frontend Vite dev/preview server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5175"] if DEMO_MODE else [
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:5174",
        "http://localhost:5174",
        "http://127.0.0.1:4173",
        "http://localhost:4173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

app.add_middleware(RequestResourceLimits)

# ---------------------------------------------------------------------------
# In-Memory Rate Limiter for Login Endpoint
# ---------------------------------------------------------------------------
LOGIN_ATTEMPTS: Dict[str, List[float]] = defaultdict(list)
LOGIN_RATE_LIMIT = 10  # Max 10 attempts per minute per IP
LOGIN_RATE_WINDOW = 60.0  # 60 seconds
LOGIN_PAIR_LIMIT = 5  # Attempts per source/account pair, not a global account ban.
LOGIN_PAIR_ATTEMPTS: Dict[tuple, List[float]] = {}
_LOGIN_RATE_LOCK = Lock()


def check_account_source_rate_limit(request: Request, username: str) -> None:
    """Bound attempts for known and unknown names equally, before password hashing.

    Do not accept untrusted forwarding headers. For the supported local proxy,
    the backend may see one shared source; the wait is bounded to one minute.
    """
    ip = request.client.host if request.client else "127.0.0.1"
    key = (str(auth_db_path(DB_PATH)), ip, username.strip().casefold())
    now = rate_clock()
    with _LOGIN_RATE_LOCK:
        if len(LOGIN_PAIR_ATTEMPTS) >= 4096 and key not in LOGIN_PAIR_ATTEMPTS:
            for old_key in list(LOGIN_PAIR_ATTEMPTS):
                if not any(now - t < LOGIN_RATE_WINDOW for t in LOGIN_PAIR_ATTEMPTS[old_key]):
                    del LOGIN_PAIR_ATTEMPTS[old_key]
            if len(LOGIN_PAIR_ATTEMPTS) >= 4096:
                raise HTTPException(status_code=429, detail="Too many login attempts. Please wait before retrying.",
                                    headers={"Retry-After": str(int(LOGIN_RATE_WINDOW))})
        timestamps = [t for t in LOGIN_PAIR_ATTEMPTS.get(key, []) if now - t < LOGIN_RATE_WINDOW]
        if len(timestamps) >= LOGIN_PAIR_LIMIT:
            retry = max(1, int(LOGIN_RATE_WINDOW - (now - timestamps[0])) + 1)
            raise HTTPException(status_code=429, detail="Too many login attempts. Please wait before retrying.",
                                headers={"Retry-After": str(retry)})
        LOGIN_PAIR_ATTEMPTS[key] = timestamps + [now]


def check_login_rate_limit(request: Request) -> None:
    """Enforce IP-level rate limiting on operator login endpoint."""
    ip = request.client.host if request.client else "127.0.0.1"
    now = rate_clock()
    with _LOGIN_RATE_LOCK:
        if len(LOGIN_ATTEMPTS) >= 1024 and ip not in LOGIN_ATTEMPTS:
            for key in list(LOGIN_ATTEMPTS):
                if not any(now - t < LOGIN_RATE_WINDOW for t in LOGIN_ATTEMPTS[key]):
                    del LOGIN_ATTEMPTS[key]
            if len(LOGIN_ATTEMPTS) >= 1024:
                raise HTTPException(status_code=429, detail="Retry later.")
        timestamps = [t for t in LOGIN_ATTEMPTS[ip] if now - t < LOGIN_RATE_WINDOW]
        if len(timestamps) >= LOGIN_RATE_LIMIT:
            retry = max(1, int(LOGIN_RATE_WINDOW - (now - timestamps[0])) + 1)
            raise HTTPException(status_code=429, detail="Too many login attempts. Please wait before retrying.", headers={"Retry-After": str(retry)})
        timestamps.append(now)
        LOGIN_ATTEMPTS[ip] = timestamps


# ---------------------------------------------------------------------------
# RBAC & Session Resolution Dependency
# ---------------------------------------------------------------------------
def get_current_operator(
    request: Request,
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Resolve cookie sessions for the browser; retain legacy explicit bearer clients."""
    token: Optional[str] = None
    cookie_auth = False
    if authorization:
        if authorization.startswith("Bearer "):
            candidate = authorization[7:].strip()
            # A web session is never accepted as a bearer credential.
            if not candidate.startswith(COOKIE_TOKEN_PREFIX):
                token = candidate
    elif not DEMO_MODE:
        candidate = request.cookies.get(COOKIE_NAME, "")
        if candidate.startswith(COOKIE_TOKEN_PREFIX):
            token = candidate
            cookie_auth = True

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if cookie_auth:
        # Validate the browser request before updating the session's activity.
        if request.method not in SAFE_METHODS:
            require_csrf(request, token)
        else:
            check_browser_origin(request)
            if request.headers.get("x-csrf-token") is not None:
                # A different login in another tab must not silently switch identities.
                try:
                    require_csrf(request, token)
                except HTTPException:
                    raise HTTPException(status_code=401, detail="Browser session changed. Sign in again.") from None

    operator_data = validate_session(token, db_path=DB_PATH)
    if not operator_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Attach token to request state for revocation and session-bound proofs.
    request.state.session_token = token
    request.state.cookie_auth = cookie_auth
    if (operator_data["must_change_password"] or operator_data["must_enroll_totp"]) and request.url.path not in {
        "/api/auth/me", "/api/auth/logout", "/api/auth/password/change", "/api/auth/totp/begin", "/api/auth/totp/confirm"
    }:
        raise HTTPException(status_code=403, detail="Complete account security setup first.")
    return operator_data


def require_role(min_role: str) -> Callable:
    """Dependency factory enforcing hierarchical role check."""
    def role_checker(operator: Dict[str, Any] = Depends(get_current_operator)) -> Dict[str, Any]:
        if not has_permission(operator["role"], min_role):
            log_audit_event(
                "ACCESS_DENIED_ROLE",
                username=operator.get("username"),
                details=f"Required role: {min_role}, User role: {operator.get('role')}",
                db_path=DB_PATH,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Requires '{min_role}' privilege level.",
            )
        return operator
    return role_checker


# ---------------------------------------------------------------------------
# Security Headers Middleware
# ---------------------------------------------------------------------------
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    if DEMO_MODE:
        # Reject non-loopback clients and unexpected Host values, even if launched incorrectly.
        from ipaddress import ip_address
        try:
            local = request.client is not None and ip_address(request.client.host).is_loopback
        except ValueError:
            local = False
        if not local or request.headers.get("host", "") not in ("127.0.0.1:8003", "127.0.0.1:5175"):
            response = Response(status_code=403, content="Local demo access only.")
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), fullscreen=(self)"
    # REST responses are data, not documents. Local Swagger/ReDoc pages have
    # their own resource requirements; do not apply this API-only policy to them.
    if request.url.path.startswith("/api/"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; sandbox"
        )
    return response


# ---------------------------------------------------------------------------
# Request & Response Models
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=1024)
    totp_code: Optional[str] = Field(None, max_length=64)


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
    password: str = Field(..., min_length=12, max_length=128)


class CreateOperatorRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=12, max_length=1024)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")
    totp_secret: Optional[str] = None


class StepUpRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=1024)
    totp_code: Optional[str] = Field(None, max_length=64)


class UpdateOperatorRequest(BaseModel):
    role: Optional[str] = Field(None, pattern="^(admin|analyst|viewer)$")
    is_active: Optional[bool] = None
    unlock: Optional[bool] = None
    revoke_sessions: bool = False
    temporary_password: Optional[str] = Field(None, min_length=12, max_length=1024)
    reset_totp: bool = False


# ---------------------------------------------------------------------------
# Public Endpoints
# ---------------------------------------------------------------------------
def registration_enabled() -> bool:
    """Self-registration is an explicit local-development opt-in, never a demo feature."""
    return not DEMO_MODE and os.getenv("HONEYNET_ALLOW_REGISTRATION") == "1"


@app.exception_handler(RequestValidationError)
async def redact_registration_validation_errors(request: Request, exc: RequestValidationError):
    # FastAPI's default validation errors may echo submitted field values.
    if request.url.path == "/api/auth/register":
        return JSONResponse(
            status_code=422,
            content={"detail": "Use a 3–64 character username and a 12–128 character password."},
        )
    if request.url.path.startswith(("/api/auth/", "/api/admin/", "/api/soc/")):
        return JSONResponse(status_code=422, content={"detail": "Invalid account security request."})
    return await request_validation_exception_handler(request, exc)


@app.get("/api/health")
def api_health() -> Dict[str, Any]:
    """Unauthenticated health status endpoint."""
    online, _ = check_database_status(DB_PATH)
    if online and auth_db_path(DB_PATH).resolve() != Path(DB_PATH).resolve():
        try:
            init_auth_db(DB_PATH)
        except (OSError, RuntimeError, sqlite3.Error):
            online = False
    return {
        "status": "online",
        "database_online": online,
        "database_status": "Database online" if online else "Database unavailable",
        "read_only": True,
        "demo_mode": DEMO_MODE,
        **({"live_lab": True} if current_run() else {}),
        "registration_enabled": registration_enabled(),
        "demo_accounts": demo_accounts() if DEMO_MODE else [],
    }


@app.post("/api/auth/register", status_code=201)
def api_register(payload: RegisterRequest, request: Request) -> Dict[str, str]:
    """Create a restricted viewer account; sign-in remains a separate operation."""
    if not registration_enabled():
        raise HTTPException(status_code=403, detail="Account registration is disabled.")
    check_browser_origin(request)
    # Share the existing IP-based authentication budget to limit password hashing.
    check_login_rate_limit(request)
    if payload.username.casefold().startswith("demo_"):
        raise HTTPException(status_code=400, detail="Choose a different username.")
    try:
        create_operator(
            username=payload.username,
            password=payload.password,
            role="viewer",
            db_path=DB_PATH,
        )
    except (ValueError, sqlite3.IntegrityError):
        # Do not return database errors or account details.
        raise HTTPException(status_code=409, detail="Unable to create account with those details.") from None
    return {"status": "registered"}


@app.post("/api/auth/login")
def api_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    _rate_limit: None = Depends(check_login_rate_limit),
) -> Dict[str, Any]:
    """Issue an HttpOnly normal session or an isolated demo bearer token."""
    if not DEMO_MODE:
        check_browser_origin(request)
    check_account_source_rate_limit(request, payload.username)
    ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent")

    success, err_msg, op_data = authenticate_operator(
        username=payload.username.strip(),
        password=payload.password,
        totp_code=payload.totp_code,
        ip_address=ip,
        user_agent=ua,
        db_path=DB_PATH,
        allow_recovery=True,
    )

    if not success or not op_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="TOTP 2FA code required" if err_msg and err_msg.startswith("TOTP 2FA code required") else "Invalid username or password.",
        )

    try:
        token = create_session(
            operator_id=op_data["id"],
            ip_address=ip,
            user_agent=ua,
            db_path=DB_PATH,
            expected_epoch=op_data["auth_epoch"],
            cookie_session=not DEMO_MODE,
        )
    except ValueError:
        raise HTTPException(status_code=401, detail="Sign in again.")

    if DEMO_MODE:
        transport = {"token": token}
    else:
        previous = request.cookies.get(COOKIE_NAME, "")
        if previous.startswith(COOKIE_TOKEN_PREFIX):
            revoke_session(previous, db_path=DB_PATH)
        set_session_cookie(response, token)
        response.delete_cookie("soc_session")
        transport = {"csrf_token": csrf_token(token)}

    return {
        **transport,
        "operator": {
            "id": op_data["id"],
            "username": op_data["username"],
            "role": op_data["role"],
            "totp_enabled": op_data["totp_enabled"],
            "must_change_password": op_data["must_change_password"],
            "must_enroll_totp": op_data["must_enroll_totp"],
        },
    }


@app.post("/api/auth/logout")
def api_logout(
    request: Request,
    response: Response,
    operator: Dict[str, Any] = Depends(get_current_operator),
) -> Dict[str, Any]:
    """Revoke operator session token."""
    token = getattr(request.state, "session_token", None)
    if token:
        revoke_session(token, db_path=DB_PATH)
    if getattr(request.state, "cookie_auth", False):
        clear_session_cookie(response)
    log_audit_event("LOGOUT", username=operator.get("username"), db_path=DB_PATH)
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def api_auth_me(request: Request, operator: Dict[str, Any] = Depends(get_current_operator)) -> Dict[str, Any]:
    """Restore the browser profile and its CSRF proof without exposing the cookie."""
    result = {"operator": {key: value for key, value in operator.items() if key != "auth_epoch"}}
    if getattr(request.state, "cookie_auth", False):
        result["csrf_token"] = csrf_token(request.state.session_token)
    return result


# ---------------------------------------------------------------------------
# Account-owner security actions
# ---------------------------------------------------------------------------
class PasswordChangeRequest(StepUpRequest):
    new_password: str = Field(..., min_length=12, max_length=1024)

class TotpConfirmRequest(BaseModel):
    code: str = Field(..., pattern=r"^\d{6}$")

_TOTP_PENDING = {}
_TOTP_LOCK = Lock()
_TOTP_TTL = 300

def security_session(conn, request, operator):
    row = conn.execute("""SELECT o.is_active, o.role, o.totp_enabled, COALESCE(s.auth_epoch,0) AS auth_epoch,
        COALESCE(s.must_change_password,0) AS must_change_password,
        COALESCE(s.must_enroll_totp,0) AS must_enroll_totp
        FROM operators o JOIN operator_sessions ses ON ses.operator_id=o.id
        LEFT JOIN operator_security s ON s.operator_id=o.id
        WHERE o.id=? AND ses.session_token_hash=? AND julianday(ses.expires_at)>julianday('now')""",
        (operator["operator_id"], hash_token(request.state.session_token))).fetchone()
    if not row or not row["is_active"] or row["auth_epoch"] != operator["auth_epoch"]:
        raise HTTPException(status_code=403, detail="Account changed. Sign in again.")
    return row


def require_live_admin(conn, request, admin):
    """Recheck authorization inside the identity write transaction."""
    row = security_session(conn, request, admin)
    if (row["role"] != "admin" or row["must_change_password"] or row["must_enroll_totp"]
            or (not DEMO_MODE and not row["totp_enabled"])):
        raise HTTPException(status_code=403, detail="Administrator access changed.")


def verify_owner(payload, operator):
    success, _, data = authenticate_operator(operator["username"], payload.password, totp_code=payload.totp_code, db_path=DB_PATH)
    if not success or not data or data["id"] != operator["operator_id"] or data["auth_epoch"] != operator["auth_epoch"]:
        raise HTTPException(status_code=403, detail="Reauthentication failed.")

@app.post("/api/auth/password/change")
def api_change_password(payload: PasswordChangeRequest, request: Request, response: Response,
                        operator: Dict[str,Any] = Depends(get_current_operator),
                        _rate: None = Depends(check_login_rate_limit)):
    verify_owner(payload, operator)
    if payload.new_password == payload.password:
        raise HTTPException(status_code=400, detail="Choose a different password.")
    new_hash = hash_password(payload.new_password)
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        conn.execute("BEGIN IMMEDIATE")
        security_session(conn, request, operator)
        oid = operator["operator_id"]
        conn.execute("UPDATE operators SET password_hash=?, failed_login_attempts=0, locked_until=NULL, updated_at=datetime('now','utc') WHERE id=?", (new_hash, oid))
        conn.execute("""INSERT INTO operator_security(operator_id,must_change_password,auth_epoch) VALUES(?,0,1)
            ON CONFLICT(operator_id) DO UPDATE SET must_change_password=0,auth_epoch=auth_epoch+1""", (oid,))
        conn.execute("DELETE FROM operator_sessions WHERE operator_id=?", (oid,))
        conn.execute("INSERT INTO auth_audit_log(event_type,username) VALUES(?,?)", ("PASSWORD_CHANGED", operator["username"]))
        conn.commit()
        if getattr(request.state, "cookie_auth", False):
            clear_session_cookie(response)
        return {"status":"changed", "sign_in_required":True}
    finally:
        conn.close()

@app.post("/api/auth/totp/begin")
def api_totp_begin(payload: StepUpRequest, request: Request,
                   operator: Dict[str,Any] = Depends(get_current_operator),
                   _rate: None = Depends(check_login_rate_limit)):
    if operator["must_change_password"] or operator["totp_enabled"]:
        raise HTTPException(status_code=409, detail="Complete password change first, or use administrator recovery for an existing factor.")
    verify_owner(payload, operator)
    key = (str(auth_db_path(DB_PATH)), hash_token(request.state.session_token))
    secret = pyotp.random_base32()
    qr_image = provisioning_qr(secret, operator["username"])
    now = time.monotonic()
    with _TOTP_LOCK:
        for k in list(_TOTP_PENDING):
            if _TOTP_PENDING[k][3] <= now:
                del _TOTP_PENDING[k]
        if len(_TOTP_PENDING) >= 1024 and key not in _TOTP_PENDING:
            raise HTTPException(status_code=429, detail="Retry later.")
        _TOTP_PENDING[key] = (operator["operator_id"], operator["auth_epoch"], secret, now + _TOTP_TTL)
    log_audit_event("TOTP_ENROLLMENT_STARTED", username=operator["username"], db_path=DB_PATH)
    return {"secret":secret, "qr_image":qr_image, "expires_in":_TOTP_TTL}

@app.post("/api/auth/totp/confirm")
def api_totp_confirm(payload: TotpConfirmRequest, request: Request, response: Response,
                     operator: Dict[str,Any] = Depends(get_current_operator),
                     _rate: None = Depends(check_login_rate_limit)):
    key = (str(auth_db_path(DB_PATH)), hash_token(request.state.session_token))
    with _TOTP_LOCK:
        record = _TOTP_PENDING.pop(key, None)
    step = matching_totp_step(record[2], payload.code) if record else None
    if (not record or record[:2] != (operator["operator_id"], operator["auth_epoch"])
            or record[3] <= time.monotonic() or step is None):
        log_audit_event("TOTP_ENROLLMENT_DENIED", username=operator["username"], db_path=DB_PATH)
        raise HTTPException(status_code=403, detail="Enrollment expired or code invalid. Start again.")
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = security_session(conn, request, operator)
        if row["totp_enabled"] or row["must_change_password"]:
            raise HTTPException(status_code=409, detail="Account security state changed.")
        oid = operator["operator_id"]
        try:
            stored_secret = encrypt_for_operator(conn, operator["username"], record[2], auth_db_path(DB_PATH))
        except TotpStorageError:
            raise HTTPException(status_code=503, detail="Authenticator storage unavailable. Contact your administrator.") from None
        clear_factor_state(conn, oid)
        consume_totp_step(conn, oid, step)
        codes = replace_recovery_codes(conn, oid)
        conn.execute("UPDATE operators SET totp_secret=?, totp_enabled=1, updated_at=datetime('now','utc') WHERE id=?", (stored_secret,oid))
        conn.execute("""INSERT INTO operator_security(operator_id,must_enroll_totp,auth_epoch) VALUES(?,0,1)
            ON CONFLICT(operator_id) DO UPDATE SET must_enroll_totp=0,auth_epoch=auth_epoch+1""", (oid,))
        conn.execute("DELETE FROM operator_sessions WHERE operator_id=?", (oid,))
        conn.execute("INSERT INTO auth_audit_log(event_type,username) VALUES(?,?)", ("TOTP_ENROLLED", operator["username"]))
        conn.commit()
        if getattr(request.state, "cookie_auth", False):
            clear_session_cookie(response)
        return {"status":"enabled", "sign_in_required":True, "recovery_codes": codes}
    finally:
        conn.close()


@app.post("/api/auth/recovery-codes/regenerate")
def api_regenerate_recovery_codes(payload: StepUpRequest, request: Request,
                                  operator: Dict[str,Any] = Depends(get_current_operator),
                                  _rate: None = Depends(check_login_rate_limit)):
    """Replace recovery codes after fresh password and unused TOTP verification."""
    if not operator["totp_enabled"]:
        raise HTTPException(status_code=409, detail="Enroll an authenticator first.")
    verify_owner(payload, operator)
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        conn.execute("BEGIN IMMEDIATE")
        security_session(conn, request, operator)
        codes = replace_recovery_codes(conn, operator["operator_id"])
        conn.execute("INSERT INTO auth_audit_log(event_type,username) VALUES(?,?)",
                     ("RECOVERY_CODES_REGENERATED", operator["username"]))
        conn.commit()
        return {"recovery_codes": codes}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Aggregate overview (Viewer+); detailed telemetry and diagnostics (Analyst+)
# ---------------------------------------------------------------------------
@app.get("/api/overview")
def api_overview(_user: Dict[str, Any] = Depends(require_role("viewer"))) -> Dict[str, Any]:
    metrics = get_overview_metrics(DB_PATH)
    if _user["role"] == "viewer":
        counts = {key: metrics[key] for key in ("total_events", "total_sessions", "total_alerts")}
        counts["flagged_sessions"] = metrics["malicious_sessions"] + metrics["suspicious_sessions"]
        # Bucket every count to reduce small-number inference from exact totals.
        return {"metrics": {key: (value // 5 * 5 if value >= 5 else None) for key, value in counts.items()}, "bucket_size": 5}
    attackers = get_attacker_summary(db_path=DB_PATH)
    return {
        "metrics": metrics,
        "unique_attackers": len(attackers),
    }


@app.get("/api/timeline")
def api_timeline(
    limit: int = Query(default=50, ge=1, le=500),
    _user: Dict[str, Any] = Depends(require_role("analyst")),
) -> List[Dict[str, Any]]:
    return get_sessions_timeline(limit=limit, db_path=DB_PATH)


_sse_lock = Lock()
_sse_connections = 0
MAX_SSE_CONNECTIONS = 16


def _parse_last_event_id(raw_value: Optional[str]) -> int:
    if raw_value is None:
        return 0
    text = raw_value.strip()
    if not text or not text.isdigit():
        return 0
    return max(0, int(text))


@app.get("/api/events/stream")
async def api_events_stream(
    request: Request,
    last_event_id: Optional[str] = Query(default=None, max_length=32),
    max_batches: Optional[int] = Query(default=None, ge=1, le=50),
    _user: Dict[str, Any] = Depends(require_role("analyst")),
):
    """Authenticated Server-Sent Events (SSE) stream of newly ingested telemetry."""
    global _sse_connections
    with _sse_lock:
        if _sse_connections >= MAX_SSE_CONNECTIONS:
            raise HTTPException(status_code=429, detail="Too many active event streams.")
        _sse_connections += 1

    cursor_id = _parse_last_event_id(request.headers.get("last-event-id") or last_event_id)
    session_token = getattr(request.state, "session_token", "")

    async def event_generator():
        nonlocal cursor_id
        global _sse_connections
        batches = 0
        last_heartbeat = rate_clock()
        try:
            # Emit initial retry hint so EventSource / fetch clients reconnect cleanly.
            yield "retry: 3000\n\n"
            while True:
                if await request.is_disconnected():
                    break
                if not session_token or not validate_session(session_token, db_path=DB_PATH):
                    yield "event: session_expired\ndata: {\"detail\":\"Session expired\"}\n\n"
                    break

                rows: List[Dict[str, Any]] = []
                online, _ = check_database_status(DB_PATH)
                if online:
                    with closing(get_connection(DB_PATH)) as conn:
                        cur = conn.cursor()
                        if cursor_id == 0:
                            # On initial connect without Last-Event-ID, send up to 50 recent events in chronological order.
                            cur.execute(
                                """
                                SELECT id, event_id, session_id, timestamp, event_type,
                                       source_ip, source_port, sensor, created_at
                                FROM raw_events
                                ORDER BY id DESC
                                LIMIT 50;
                                """
                            )
                            rows = [dict(r) for r in reversed(cur.fetchall())]
                        else:
                            cur.execute(
                                """
                                SELECT id, event_id, session_id, timestamp, event_type,
                                       source_ip, source_port, sensor, created_at
                                FROM raw_events
                                WHERE id > ?
                                ORDER BY id ASC
                                LIMIT 100;
                                """,
                                (cursor_id,),
                            )
                            rows = [dict(r) for r in cur.fetchall()]

                for row in rows:
                    row_id = int(row["id"])
                    if row_id <= cursor_id:
                        continue
                    cursor_id = row_id
                    yield f"id: {row_id}\nevent: telemetry\ndata: {json.dumps(row)}\n\n"
                    last_heartbeat = rate_clock()

                batches += 1
                if max_batches is not None and batches >= max_batches:
                    break

                if rate_clock() - last_heartbeat >= 15.0:
                    yield ": heartbeat\n\n"
                    last_heartbeat = rate_clock()

                await asyncio.sleep(2.0)
        finally:
            with _sse_lock:
                _sse_connections = max(0, _sse_connections - 1)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/events")
def api_events(
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=100000),
    event_type: Optional[str] = Query(None, max_length=128),
    source_ip: Optional[str] = Query(None, max_length=128),
    session_id: Optional[str] = Query(None, max_length=256),
    _user: Dict[str, Any] = Depends(require_role("analyst")),
) -> Dict[str, Any]:
    events = get_live_events(
        limit=limit,
        offset=offset,
        event_type=event_type,
        source_ip=source_ip,
        session_id=session_id,
        db_path=DB_PATH,
    )
    return {
        "limit": limit,
        "offset": offset,
        "count": len(events),
        "events": events,
    }


@app.get("/api/sessions")
def api_sessions(
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=100000),
    predicted_label: Optional[str] = Query(None, max_length=64),
    status: Optional[str] = Query(None, max_length=64),
    min_score: float = Query(default=0.0, ge=0.0, le=1.0),
    _user: Dict[str, Any] = Depends(require_role("analyst")),
) -> List[Dict[str, Any]]:
    return get_sessions(
        limit=limit,
        offset=offset,
        predicted_label=predicted_label,
        status=status,
        min_score=min_score,
        db_path=DB_PATH,
    )


@app.get("/api/sessions/{session_id}")
def api_session_detail(
    session_id: str,
    _user: Dict[str, Any] = Depends(require_role("analyst")),
) -> Dict[str, Any]:
    sess = get_session_detail(session_id, db_path=DB_PATH)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    events = get_session_events(session_id, limit=200, db_path=DB_PATH)
    return {
        "session": sess,
        "events": events,
        "attack_mapping": review.mapping(DB_PATH, session_id),
    }


@app.post("/api/sessions/{session_id}/review", status_code=202)
def start_review(session_id: str, request: Request, revision: str = Query(..., min_length=64, max_length=64),
                 operator: dict = Depends(require_role("analyst"))):
    config = review.settings()
    if DEMO_MODE or not config:
        raise HTTPException(403, "Local review disabled")
    try:
        evidence, rules, _, current = review.snapshot(DB_PATH, session_id)
    except (ValueError, RuntimeError, OSError, sqlite3.Error):
        raise HTTPException(404, "Review snapshot unavailable") from None
    if revision != current or not rules:
        raise HTTPException(409, "Refresh session evidence")
    username, db = operator["username"], DB_PATH

    def audit(state, job):
        log_audit_event("LOCAL_REVIEW_" + state, username=username, details=job, db_path=db)

    job = review.reviews.start(hash_token(request.state.session_token), config, evidence, rules, audit)
    if job is None:
        raise HTTPException(429, "Review busy")
    return {"job": job}


@app.get("/api/local-reviews/{job}")
def read_review(job: str, request: Request, operator: dict = Depends(require_role("analyst"))):
    result = review.reviews.get(hash_token(request.state.session_token), job)
    if DEMO_MODE or not review.settings() or result is None:
        raise HTTPException(404, "Review unavailable")
    return result


@app.get("/api/local-review-status")
def local_review_status(operator: dict = Depends(require_role("analyst"))):
    if DEMO_MODE:
        return {"status": "disabled"}
    return review.model_status()


@app.get("/api/attackers")
def api_attackers(_user: Dict[str, Any] = Depends(require_role("analyst"))) -> List[Dict[str, Any]]:
    return get_attacker_summary(db_path=DB_PATH)


@app.get("/api/distribution")
def api_event_distribution(_user: Dict[str, Any] = Depends(require_role("analyst"))) -> List[Dict[str, Any]]:
    return get_event_type_distribution(db_path=DB_PATH)


@app.get("/api/alerts")
def api_alerts(
    limit: int = Query(default=200, ge=1, le=1000),
    severity: Optional[str] = Query(None, max_length=64),
    alert_type: Optional[str] = Query(None, max_length=128),
    _user: Dict[str, Any] = Depends(require_role("analyst")),
) -> List[Dict[str, Any]]:
    return get_alerts(limit=limit, db_path=DB_PATH, severity=severity, alert_type=alert_type)



@app.get("/api/soc/alerts")
def api_soc_alerts(limit: int = Query(25, ge=1, le=100),
                   before: Optional[int] = Query(None, ge=1),
                   severity: Optional[str] = Query(None, pattern="^(INFO|WARNING|HIGH|CRITICAL)$"),
                   state: Optional[str] = Query(None, pattern="^(OPEN|ACKNOWLEDGED|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$"),
                   search: Optional[str] = Query(None, max_length=128),
                   mine: bool = False, actor: Dict[str, Any] = Depends(require_role("analyst"))):
    return list_cases(DB_PATH, limit=limit, before=before, severity=severity, state=state,
                      search=search, assignee=actor["operator_id"] if mine else None)


@app.get("/api/soc/assignees")
def api_soc_assignees(actor: Dict[str, Any] = Depends(require_role("analyst"))):
    with closing(get_connection(auth_db_path(DB_PATH))) as conn:
        return [dict(r) for r in conn.execute("""SELECT o.id,o.username,o.role FROM operators o
          LEFT JOIN operator_security s ON s.operator_id=o.id
          WHERE o.is_active=1 AND o.role IN ('analyst','admin') AND (o.totp_enabled=1 OR ?)
          AND COALESCE(s.must_change_password,0)=0 AND COALESCE(s.must_enroll_totp,0)=0
          ORDER BY CASE WHEN o.id=? THEN 0 ELSE 1 END,o.username LIMIT 200""",(DEMO_MODE,actor["operator_id"]))]


@app.get("/api/soc/alerts/{alert_id}")
def api_soc_detail(alert_id: int, before: Optional[int] = Query(None, ge=1),
                   actor: Dict[str, Any] = Depends(require_role("analyst"))):
    return case_detail(DB_PATH,alert_id,before)


@app.post("/api/soc/alerts/{alert_id}/actions")
def api_soc_action(alert_id: int, payload: CaseAction, request: Request,
                   actor: Dict[str, Any] = Depends(require_role("analyst"))):
    assignee = None
    if payload.action == "assign" and payload.assignee_id is not None:
        with closing(get_connection(auth_db_path(DB_PATH))) as conn:
            row = conn.execute("""SELECT o.username FROM operators o LEFT JOIN operator_security s ON s.operator_id=o.id
                WHERE o.id=? AND o.is_active=1 AND o.role IN ('analyst','admin') AND (o.totp_enabled=1 OR ?)
                AND COALESCE(s.must_change_password,0)=0 AND COALESCE(s.must_enroll_totp,0)=0""",(payload.assignee_id,DEMO_MODE)).fetchone()
        if not row:
            raise HTTPException(400,"Assignment requires an eligible active analyst or administrator.")
        assignee = row["username"]
    # Recheck the session immediately before the telemetry transaction. The
    # identity and telemetry files have separate transactions.
    current = validate_session(request.state.session_token, db_path=DB_PATH)
    if not current or not has_permission(current["role"],"analyst") or current["must_change_password"] or current["must_enroll_totp"]:
        raise HTTPException(403,"Analyst access changed.")
    return apply_action(DB_PATH,alert_id,payload,current,assignee)


@app.get("/api/soc/policy")
def api_soc_policy(actor: Dict[str, Any] = Depends(require_role("analyst"))):
    with closing(get_connection(DB_PATH)) as conn:
        return policy(conn)


@app.get("/api/soc/policy/history")
def api_soc_policy_history(before: Optional[int] = Query(None, ge=1),
                           actor: Dict[str, Any] = Depends(require_role("admin"))):
    with closing(get_connection(DB_PATH)) as conn:
        rows = conn.execute("""SELECT * FROM detection_policy_history
           WHERE (? IS NULL OR revision<?) ORDER BY revision DESC LIMIT 51""",(before,before)).fetchall()
        return {"items":[dict(r) for r in rows[:50]],"next_before":rows[49]["revision"] if len(rows)>50 else None}


@app.put("/api/soc/policy")
def api_soc_change_policy(payload: PolicyChange, request: Request,
                          actor: Dict[str, Any] = Depends(require_role("admin")),
                          x_step_up: Optional[str] = Header(None)):
    require_step_up(request,actor,x_step_up)
    current = validate_session(request.state.session_token,db_path=DB_PATH)
    if not current or current["role"]!="admin" or current["must_change_password"] or current["must_enroll_totp"]:
        raise HTTPException(403,"Administrator access changed.")
    return change_policy(DB_PATH,payload,current)


@app.get("/api/ml-performance")
def api_ml_performance(_user: Dict[str, Any] = Depends(require_role("analyst"))) -> Dict[str, Any]:
    meta_path = get_model_metadata_path(MODEL_PATH)
    if not meta_path.exists():
        return {
            "available": False,
            "disclaimer": "SYNTHETIC BENCHMARK ONLY. Not real-world accuracy.",
            "message": "Model metadata file not found.",
        }

    try:
        _, metadata = verified_model_bytes(MODEL_PATH)
        meta = json.loads(metadata)
        try:
            drift = monitor_distribution(DB_PATH, meta.get("training_reference"))
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            drift = {"status":"COMPARISON_UNAVAILABLE","samples":0,"features":[]}
        return {
            "available": True,
            "disclaimer": "SYNTHETIC BENCHMARK ONLY. Not real-world accuracy. Scores are uncalibrated decision values.",
            "hyperparameters": meta.get("hyperparameters", {}),
            "feature_names": meta.get("feature_names", []),
            "classification_report": meta.get("classification_report", {}),
            "confusion_matrix": meta.get("confusion_matrix", []),
            "trained_at": meta.get("trained_at"),
            "scenario_benchmark": meta.get("scenario_benchmark"),
            "evaluation_version": meta.get("evaluation_version"),
            "drift": drift,
        }
    except Exception:
        return {"available": False, "disclaimer": "SYNTHETIC BENCHMARK ONLY. Not real-world accuracy.",
                "message": "Model or metadata is unverified. Retrain using a trusted publishing environment."}


@app.get("/api/system-health")
def api_system_health(_user: Dict[str, Any] = Depends(require_role("analyst"))) -> Dict[str, Any]:
    return get_system_health(db_path=DB_PATH)


# ---------------------------------------------------------------------------
# Analyst+ Endpoints: Data Export
# ---------------------------------------------------------------------------
@app.get("/api/export/{entity}")
def api_export_data(
    entity: str,
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    limit: int = Query(default=MAX_EXPORT_ROWS, ge=1, le=MAX_EXPORT_ROWS),
    user: Dict[str, Any] = Depends(require_role("analyst")),
) -> Response:
    """Export a bounded, explicitly allowlisted subset of threat data."""
    if entity not in EXPORT_FIELDS:
        raise HTTPException(status_code=400, detail="Invalid export entity.")
    # Fetch one extra row to tell the caller whether the result was truncated.
    if entity == "attackers":
        data = get_attacker_summary(db_path=DB_PATH, limit=limit + 1)
    elif entity == "alerts":
        data = get_alerts(limit=limit + 1, db_path=DB_PATH)
    else:
        data = get_sessions(limit=limit + 1, db_path=DB_PATH)

    truncated = len(data) > limit
    rows = data[:limit]
    try:
        content, media_type = serialize_export(entity, rows, format)
    except ExportTooLarge:
        raise HTTPException(
            status_code=413, detail="Export is too large. Retry with a smaller limit."
        ) from None
    except (TypeError, ValueError):
        raise HTTPException(status_code=500, detail="Unable to serialize export.") from None

    log_audit_event(
        "DATA_EXPORTED", username=user.get("username"),
        details=f"Entity: {entity}, Format: {format}, Rows: {len(rows)}, Truncated: {truncated}",
        db_path=DB_PATH,
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f"attachment; filename=honeynet_{entity}.{format}",
            "X-Export-Row-Count": str(len(rows)),
            "X-Export-Truncated": "true" if truncated else "false",
        },
    )


# ---------------------------------------------------------------------------
# Administrator-Only Endpoints
# ---------------------------------------------------------------------------
# Single-use step-up proofs are bound to the acting session and database.
_STEP_UP = {}
_STEP_UP_LOCK = Lock()
_STEP_UP_TTL = 120

@app.post("/api/admin/reauth")
def api_admin_reauth(payload: StepUpRequest, request: Request,
                     admin: Dict[str, Any] = Depends(require_role("admin")),
                     _rate: None = Depends(check_login_rate_limit)) -> Dict[str, Any]:
    success, _, data = authenticate_operator(admin["username"], payload.password,
                                            totp_code=payload.totp_code, db_path=DB_PATH)
    if (not success or not data or data["role"] != "admin" or data["id"] != admin["operator_id"]
            or data["auth_epoch"] != admin["auth_epoch"] or data["must_change_password"]
            or data["must_enroll_totp"]):
        log_audit_event("ADMIN_STEP_UP_DENIED", username=admin["username"], db_path=DB_PATH)
        raise HTTPException(status_code=403, detail="Reauthentication failed.")
    current = validate_session(request.state.session_token, db_path=DB_PATH)
    if (not current or current["role"] != "admin" or current["operator_id"] != admin["operator_id"]
            or current["auth_epoch"] != admin["auth_epoch"] or current["must_change_password"]
            or current["must_enroll_totp"]):
        raise HTTPException(status_code=403, detail="Administrator access changed.")
    proof = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _STEP_UP_LOCK:
        for key in list(_STEP_UP):
            if _STEP_UP[key][4] <= now:
                del _STEP_UP[key]
        if len(_STEP_UP) >= 1024:
            raise HTTPException(status_code=429, detail="Retry later.")
        _STEP_UP[hash_token(proof)] = (str(auth_db_path(DB_PATH)), admin["operator_id"],
                                    hash_token(request.state.session_token), admin["auth_epoch"], now + _STEP_UP_TTL)
    log_audit_event("ADMIN_STEP_UP_GRANTED", username=admin["username"], db_path=DB_PATH)
    return {"proof": proof, "expires_in": _STEP_UP_TTL}

def require_step_up(request: Request, admin: Dict[str, Any], proof: Optional[str]) -> None:
    binding = (str(auth_db_path(DB_PATH)), admin["operator_id"],
               hash_token(request.state.session_token), admin["auth_epoch"])
    valid = False
    if proof and len(proof) == 43 and proof.isascii():
        key = hash_token(proof)
        with _STEP_UP_LOCK:
            record = _STEP_UP.get(key)
            if record and record[4] <= time.monotonic():
                del _STEP_UP[key]
            elif record and record[:4] == binding:
                # Only the bound session can consume a live proof; single use.
                del _STEP_UP[key]
                valid = True
    if not valid:
        log_audit_event("ADMIN_STEP_UP_DENIED", username=admin["username"], db_path=DB_PATH)
        raise HTTPException(status_code=403, detail="Fresh administrator reauthentication required.")

@app.get("/api/admin/stats")
def api_admin_stats(_admin: Dict[str, Any] = Depends(require_role("admin"))) -> Dict[str, Any]:
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        row = conn.execute("""SELECT COUNT(*) AS total,
            COALESCE(SUM(is_active = 1),0) AS active,
            COALESCE(SUM(is_active = 0),0) AS disabled,
            0 AS locked,
            COALESCE(SUM(is_active = 1 AND failed_login_attempts >= 5),0) AS repeated_failures,
            COALESCE(SUM(totp_enabled = 1),0) AS two_factor
            FROM operators""").fetchone()
        counts = dict(row)
        counts["failed_logins_24h"] = conn.execute(
            "SELECT COUNT(*) FROM auth_audit_log WHERE event_type LIKE 'LOGIN_FAILED_%' AND julianday(timestamp) >= julianday('now','-1 day')"
        ).fetchone()[0]
        counts["roles"] = {r["role"]: r["count"] for r in conn.execute("SELECT role, COUNT(*) AS count FROM operators GROUP BY role")}
        return counts
    finally:
        conn.close()

@app.get("/api/admin/operators")
def api_admin_list_operators(_admin: Dict[str, Any] = Depends(require_role("admin"))) -> List[Dict[str, Any]]:
    """List operator accounts (Administrator privilege required)."""
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT operators.id, username, role, totp_enabled, is_active, failed_login_attempts,
                   NULL AS locked_until, created_at, updated_at,
                   COALESCE(sec.must_change_password,0) AS must_change_password,
                   COALESCE(sec.must_enroll_totp,0) AS must_enroll_totp
            FROM operators LEFT JOIN operator_security sec ON sec.operator_id=operators.id
            ORDER BY operators.id ASC;
            """
        )
        rows = [dict(row) for row in cur.fetchall()]
        for row in rows:
            row["must_enroll_totp"] = enrollment_required(row["role"], row["totp_enabled"], row["must_enroll_totp"])
        return rows
    finally:
        conn.close()


@app.post("/api/admin/operators")
def api_admin_create_operator(
    payload: CreateOperatorRequest,
    request: Request,
    admin: Dict[str, Any] = Depends(require_role("admin")),
    x_step_up: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Provision a new operator account (Administrator privilege required)."""
    if payload.totp_secret is not None:
        raise HTTPException(status_code=400, detail="TOTP secrets must be enrolled by the account owner.")
    require_step_up(request, admin, x_step_up)
    username = payload.username.strip()
    if len(username) < 3 or len(payload.password) < 12 or (not DEMO_MODE and username.casefold() in DEMO_USERNAMES):
        raise HTTPException(status_code=400, detail="Invalid account details.")
    password_hash = hash_password(payload.password)
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        conn.execute("BEGIN IMMEDIATE")
        require_live_admin(conn, request, admin)
        cursor = conn.execute("INSERT INTO operators(username,password_hash,role) VALUES(?,?,?)", (username, password_hash, payload.role))
        op_id = cursor.lastrowid
        conn.execute("INSERT INTO auth_audit_log(event_type,username,details) VALUES(?,?,?)",
                     ("OPERATOR_PROVISIONED_BY_ADMIN", admin["username"], f"Target id: {op_id}; role: {payload.role}"))
        conn.commit()
        return {"id": op_id, "username": username, "role": payload.role, "totp_enabled": False}
    except sqlite3.IntegrityError:
        conn.rollback()
        log_audit_event("OPERATOR_CREATE_DENIED", username=admin["username"], db_path=DB_PATH)
        raise HTTPException(status_code=409, detail="Account cannot be created.")
    except HTTPException:
        conn.rollback()
        log_audit_event("OPERATOR_CREATE_DENIED", username=admin["username"], db_path=DB_PATH)
        raise
    finally:
        conn.close()


@app.patch("/api/admin/operators/{operator_id}")
def api_admin_update_operator(
    operator_id: int,
    payload: UpdateOperatorRequest,
    request: Request,
    admin: Dict[str, Any] = Depends(require_role("admin")),
    x_step_up: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Update role/status and perform audited account recovery atomically."""
    require_step_up(request, admin, x_step_up)
    if operator_id == admin["operator_id"] and (payload.temporary_password is not None or payload.reset_totp):
        raise HTTPException(status_code=409, detail="Use account security settings for your own account.")
    temp_hash = hash_password(payload.temporary_password) if payload.temporary_password is not None else None
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        conn.execute("BEGIN IMMEDIATE")
        require_live_admin(conn, request, admin)
        target = conn.execute("SELECT id, username, role, is_active FROM operators WHERE id=?", (operator_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Operator not found.")
        new_role = payload.role if payload.role is not None else target["role"]
        new_active = int(payload.is_active) if payload.is_active is not None else target["is_active"]
        if operator_id == admin["operator_id"] and (new_role != "admin" or not new_active):
            raise HTTPException(status_code=409, detail="Cannot change your own role or disable your own account.")
        if target["role"] == "admin" and target["is_active"] and (new_role != "admin" or not new_active):
            remaining = conn.execute("SELECT COUNT(*) FROM operators WHERE id != ? AND role='admin' AND is_active=1", (operator_id,)).fetchone()[0]
            if remaining == 0:
                raise HTTPException(status_code=409, detail="At least one active administrator is required.")
        changed = new_role != target["role"] or new_active != target["is_active"]
        conn.execute("UPDATE operators SET role=?, is_active=?, updated_at=datetime('now','utc') WHERE id=?", (new_role, new_active, operator_id))
        if payload.unlock:
            conn.execute("UPDATE operators SET failed_login_attempts=0, locked_until=NULL WHERE id=?", (operator_id,))
        if temp_hash is not None:
            conn.execute("UPDATE operators SET password_hash=?, failed_login_attempts=0, locked_until=NULL WHERE id=?", (temp_hash,operator_id))
            conn.execute("""INSERT INTO operator_security(operator_id,must_change_password) VALUES(?,1)
                ON CONFLICT(operator_id) DO UPDATE SET must_change_password=1""",(operator_id,))
        if payload.reset_totp:
            clear_factor_state(conn, operator_id)
            conn.execute("UPDATE operators SET totp_secret=NULL,totp_enabled=0 WHERE id=?", (operator_id,))
            conn.execute("""INSERT INTO operator_security(operator_id,must_enroll_totp) VALUES(?,1)
                ON CONFLICT(operator_id) DO UPDATE SET must_enroll_totp=1""",(operator_id,))
        revoked = changed or payload.revoke_sessions or temp_hash is not None or payload.reset_totp
        if revoked:
            conn.execute("""INSERT INTO operator_security(operator_id,auth_epoch) VALUES(?,1)
                ON CONFLICT(operator_id) DO UPDATE SET auth_epoch=auth_epoch+1""", (operator_id,))
            conn.execute("DELETE FROM operator_sessions WHERE operator_id=?", (operator_id,))
        conn.execute("INSERT INTO auth_audit_log(event_type,username,details) VALUES(?,?,?)",
                     ("OPERATOR_UPDATED_BY_ADMIN", admin["username"], f"Target id: {operator_id}; role: {new_role}; active: {new_active}; unlock: {bool(payload.unlock)}; revoked: {bool(revoked)}; password_reset: {temp_hash is not None}; totp_reset: {payload.reset_totp}"))
        conn.commit()
        return {"status": "updated", "operator_id": operator_id}
    except HTTPException as exc:
        conn.rollback()
        log_audit_event("OPERATOR_UPDATE_DENIED", username=admin["username"], details=f"Target id: {operator_id}; HTTP {exc.status_code}", db_path=DB_PATH)
        raise
    finally:
        conn.close()


@app.get("/api/admin/audit-logs")
def api_admin_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _admin: Dict[str, Any] = Depends(require_role("admin")),
) -> List[Dict[str, Any]]:
    """Retrieve immutable security & auth audit logs (Administrator privilege required)."""
    conn = get_connection(auth_db_path(DB_PATH))
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, event_type, username, ip_address, user_agent, details, timestamp
            FROM auth_audit_log
            ORDER BY timestamp DESC, id DESC
            LIMIT ?;
            """,
            (limit,),
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# IOC Management (CRUD)
# ---------------------------------------------------------------------------
class IocCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    indicator: str = Field(..., min_length=1, max_length=256)
    indicator_type: str = Field(..., pattern="^(ip|domain|hash|url|username)$")
    severity: str = Field(default="WARNING", pattern="^(INFO|WARNING|HIGH|CRITICAL)$")
    source: str = Field(default="manual", min_length=1, max_length=64)
    notes: str = Field(default="", max_length=500)


class IocUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    severity: Optional[str] = Field(default=None, pattern="^(INFO|WARNING|HIGH|CRITICAL)$")
    source: Optional[str] = Field(default=None, min_length=1, max_length=64)
    notes: Optional[str] = Field(default=None, max_length=500)


@app.get("/api/iocs")
def api_list_iocs(
    indicator_type: Optional[str] = Query(default=None, pattern="^(ip|domain|hash|url|username)$"),
    severity: Optional[str] = Query(default=None, pattern="^(INFO|WARNING|HIGH|CRITICAL)$"),
    q: Optional[str] = Query(default=None, max_length=128),
    limit: int = Query(default=100, ge=1, le=500),
    _user: Dict[str, Any] = Depends(require_role("analyst")),
) -> List[Dict[str, Any]]:
    init_db(DB_PATH)
    with closing(get_connection(DB_PATH)) as conn:
        clauses = ["1=1"]
        params: List[Any] = []
        if indicator_type:
            clauses.append("indicator_type = ?")
            params.append(indicator_type)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if q:
            clauses.append("(indicator LIKE ? OR notes LIKE ?)")
            params.extend([f"%{q.strip()}%", f"%{q.strip()}%"])
        params.append(limit)
        rows = conn.execute(
            f"""
            SELECT id, indicator, indicator_type, severity, source, notes, created_by, created_at, updated_at
            FROM iocs
            WHERE {' AND '.join(clauses)}
            ORDER BY id DESC
            LIMIT ?;
            """,
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/iocs", status_code=status.HTTP_201_CREATED)
def api_create_ioc(
    payload: IocCreateRequest,
    user: Dict[str, Any] = Depends(require_role("analyst")),
) -> Dict[str, Any]:
    indicator = normalize_indicator(payload.indicator_type, payload.indicator)
    if indicator is None or len(indicator) > 256:
        raise HTTPException(status_code=422, detail="Invalid indicator for the selected IOC type.")
    init_db(DB_PATH)
    with closing(get_connection(DB_PATH)) as conn:
        try:
            cur = conn.execute(
                """
                INSERT INTO iocs (indicator, indicator_type, severity, source, notes, created_by)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (indicator, payload.indicator_type, payload.severity, payload.source.strip(), payload.notes.strip(), user["username"]),
            )
            conn.commit()
            row = conn.execute(
                "SELECT id, indicator, indicator_type, severity, source, notes, created_by, created_at, updated_at FROM iocs WHERE id = ?;",
                (cur.lastrowid,),
            ).fetchone()
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="IOC indicator already exists for this type.")
    log_audit_event("IOC_CREATED", username=user["username"], details=f"{payload.indicator_type}:{indicator} ({payload.severity})", db_path=DB_PATH)
    return dict(row)


@app.patch("/api/iocs/{ioc_id}")
def api_update_ioc(
    ioc_id: int,
    payload: IocUpdateRequest,
    user: Dict[str, Any] = Depends(require_role("analyst")),
) -> Dict[str, Any]:
    init_db(DB_PATH)
    with closing(get_connection(DB_PATH)) as conn:
        existing = conn.execute(
            "SELECT id, indicator, indicator_type, severity, source, notes, created_by, created_at, updated_at FROM iocs WHERE id = ?;",
            (ioc_id,),
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="IOC not found.")
        new_sev = payload.severity if payload.severity is not None else existing["severity"]
        new_src = payload.source.strip() if payload.source is not None else existing["source"]
        new_notes = payload.notes.strip() if payload.notes is not None else existing["notes"]
        conn.execute(
            "UPDATE iocs SET severity = ?, source = ?, notes = ?, updated_at = datetime('now','utc') WHERE id = ?;",
            (new_sev, new_src, new_notes, ioc_id),
        )
        conn.commit()
        updated = conn.execute(
            "SELECT id, indicator, indicator_type, severity, source, notes, created_by, created_at, updated_at FROM iocs WHERE id = ?;",
            (ioc_id,),
        ).fetchone()
    log_audit_event("IOC_UPDATED", username=user["username"], details=f"IOC #{ioc_id} -> {new_sev}", db_path=DB_PATH)
    return dict(updated)


@app.delete("/api/iocs/{ioc_id}")
def api_delete_ioc(
    ioc_id: int,
    admin: Dict[str, Any] = Depends(require_role("admin")),
) -> Dict[str, Any]:
    init_db(DB_PATH)
    with closing(get_connection(DB_PATH)) as conn:
        existing = conn.execute("SELECT id, indicator, indicator_type FROM iocs WHERE id = ?;", (ioc_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="IOC not found.")
        conn.execute("DELETE FROM iocs WHERE id = ?;", (ioc_id,))
        conn.commit()
    log_audit_event("IOC_DELETED", username=admin["username"], details=f"IOC #{ioc_id} ({existing['indicator_type']}:{existing['indicator']})", db_path=DB_PATH)
    return {"status": "deleted", "id": ioc_id}
