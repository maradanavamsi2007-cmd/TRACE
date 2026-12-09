"""Authentication, password hashing, signed session tokens, CSRF, and rate limiting."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from app.config import get_settings
from app.schemas.models import PublicUser, UserRole


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Hash password with PBKDF2-HMAC-SHA256 and a random salt."""
    used_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        used_salt.encode("utf-8"),
        120_000,
    ).hex()
    return used_salt, digest


def verify_password(password: str, salt: str, expected_digest: str) -> bool:
    """Verify password in constant time."""
    _, actual_digest = hash_password(password, salt)
    return hmac.compare_digest(actual_digest, expected_digest)


def _sign_payload(payload_b64: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()


def create_session_token(user: PublicUser) -> tuple[str, str]:
    """Create a signed session token and paired CSRF token."""
    settings = get_settings()
    now = int(time.time())
    csrf_token = secrets.token_urlsafe(24)
    payload = {
        "uid": user.user_id,
        "role": user.role.value,
        "ns": user.namespace,
        "demo": user.is_demo,
        "csrf": csrf_token,
        "exp": now + settings.session_ttl_hours * 3600,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = _sign_payload(payload_b64, settings.session_secret)
    return f"{payload_b64}.{sig}", csrf_token


def decode_session_token(token: str) -> dict | None:
    """Verify and decode a signed session token."""
    if not token or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    payload_b64, sig = parts
    settings = get_settings()
    expected_sig = _sign_payload(payload_b64, settings.session_secret)
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def hash_collection_code(code: str) -> str:
    """Compute keyed HMAC-SHA256 hash of a collection code for secure storage."""
    settings = get_settings()
    normalized = code.strip().upper()
    return hmac.new(
        settings.session_secret.encode("utf-8"),
        f"collection:{normalized}".encode(),
        hashlib.sha256,
    ).hexdigest()


def verify_collection_code(candidate: str, stored_hash: str) -> bool:
    """Constant-time verification of a collection code against stored keyed hash."""
    return hmac.compare_digest(hash_collection_code(candidate), stored_hash)


class SlidingWindowRateLimiter:
    """In-memory sliding window rate limiter keyed by client IP and bucket."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        bucket = self._events[key]
        while bucket and bucket[0] <= now - window_seconds:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please wait briefly and try again.",
            )
        bucket.append(now)


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(request: Request, bucket: str, limit: int = 30, window_seconds: int = 60) -> None:
    client_host = request.client.host if request.client else "unknown"
    rate_limiter.check(f"{bucket}:{client_host}", limit=limit, window_seconds=window_seconds)


def require_csrf(request: Request, session_payload: dict) -> None:
    """Verify double-submit CSRF token for cookie-authenticated state-changing requests."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    header_token = request.headers.get("X-CSRF-Token", "")
    expected_csrf = str(session_payload.get("csrf", ""))
    if not header_token or not expected_csrf or not hmac.compare_digest(header_token, expected_csrf):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid CSRF token.",
        )


def require_custodian(user: PublicUser) -> None:
    """Enforce server-verified custodian authorization."""
    if user.role != UserRole.CUSTODIAN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authorized custodian role required.",
        )
