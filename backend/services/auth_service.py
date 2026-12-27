"""
Authentication, JWT, and Fernet token encryption utilities for VerifyFix.

Supports both ``Authorization: Bearer <token>`` headers and ``HttpOnly``
cookies (preferred for browser + SSE EventSource compatibility).
"""

import base64
import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Dict, Optional, Tuple

import jwt
from cryptography.fernet import Fernet, InvalidToken
from flask import Response, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from config import config

logger = logging.getLogger("verifyfix.auth")

ACCESS_COOKIE_NAME = "verifyfix_access"
REFRESH_COOKIE_NAME = "verifyfix_refresh"
JWT_ALGORITHM = "HS256"

_fernet_warned = False


# ---------------------------------------------------------------------------
# Password Hashing
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    """Hash a plaintext password using Werkzeug's strong default (scrypt/pbkdf2)."""
    return generate_password_hash(password)


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    """Constant-time verification against a stored password hash."""
    if not password or not password_hash:
        return False
    return check_password_hash(password_hash, password)


# ---------------------------------------------------------------------------
# Fernet Encryption for Stored GitHub Tokens (PAT / OAuth)
# ---------------------------------------------------------------------------

def _get_fernet() -> Fernet:
    global _fernet_warned
    raw_key = config.TOKEN_ENCRYPTION_KEY
    if raw_key:
        return Fernet(raw_key.encode("utf-8"))

    # Dev convenience fallback derived deterministically from SECRET_KEY
    if not _fernet_warned:
        logger.warning(
            "TOKEN_ENCRYPTION_KEY not set — deriving a dev Fernet key from FLASK_SECRET_KEY. "
            "Set a dedicated TOKEN_ENCRYPTION_KEY in production!"
        )
        _fernet_warned = True
    digest = hashlib.sha256(config.SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_token(plaintext: str) -> str:
    """Encrypt a GitHub token before persisting to PostgreSQL."""
    if not plaintext:
        raise ValueError("Cannot encrypt an empty token")
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_token(ciphertext: str) -> Optional[str]:
    """Decrypt a stored GitHub token; returns None if key changed or corrupt."""
    if not ciphertext:
        return None
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        logger.error("Failed to decrypt stored GitHub token (TOKEN_ENCRYPTION_KEY mismatch?)")
        return None


def mask_token(token_last4: str) -> str:
    """Return a safe display mask showing only the last 4 characters."""
    if not token_last4:
        return "••••"
    return f"gh_••••{token_last4}"


# ---------------------------------------------------------------------------
# JWT Access Tokens & Opaque Refresh Tokens
# ---------------------------------------------------------------------------

def create_access_token(user_id: str, email: Optional[str], role: str = "user") -> str:
    """Issue a short-lived signed HS256 JWT access token."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=config.JWT_ACCESS_EXPIRES_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, config.JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decode and validate an access JWT. Returns payload dict or None."""
    try:
        payload = jwt.decode(token, config.JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "access" or not payload.get("sub"):
            return None
        return payload
    except jwt.PyJWTError:
        return None


def hash_token(raw_token: str) -> str:
    """SHA-256 hex digest for storing opaque refresh tokens safely."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_refresh_token() -> Tuple[str, str, datetime]:
    """Generate a new opaque refresh token, its DB hash, and its expiration."""
    raw = secrets.token_urlsafe(48)
    expires_at = datetime.now(timezone.utc) + timedelta(days=config.JWT_REFRESH_EXPIRES_DAYS)
    return raw, hash_token(raw), expires_at


# ---------------------------------------------------------------------------
# Cookie Helpers
# ---------------------------------------------------------------------------

def set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> Response:
    """Attach HttpOnly access and refresh cookies to a Flask response."""
    access_max_age = config.JWT_ACCESS_EXPIRES_MINUTES * 60
    refresh_max_age = config.JWT_REFRESH_EXPIRES_DAYS * 86400

    response.set_cookie(
        ACCESS_COOKIE_NAME,
        access_token,
        max_age=access_max_age,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite=config.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        REFRESH_COOKIE_NAME,
        refresh_token,
        max_age=refresh_max_age,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite=config.COOKIE_SAMESITE,
        path="/api/auth",
    )
    return response


def clear_auth_cookies(response: Response) -> Response:
    """Clear auth cookies on logout."""
    response.delete_cookie(ACCESS_COOKIE_NAME, path="/")
    response.delete_cookie(REFRESH_COOKIE_NAME, path="/api/auth")
    return response


def extract_access_token() -> Optional[str]:
    """Extract JWT from Authorization header first, then HttpOnly access cookie."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        if token:
            return token
    cookie_token = request.cookies.get(ACCESS_COOKIE_NAME)
    return cookie_token.strip() if cookie_token else None


# ---------------------------------------------------------------------------
# Request Authentication Decorator
# ---------------------------------------------------------------------------

def get_current_user() -> Optional[Dict[str, Any]]:
    """Resolve the currently authenticated user dict from the request JWT."""
    from db.repositories import user_repo

    token = extract_access_token()
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None

    user = user_repo.get_user_by_id(payload["sub"])
    if user is None or not user.get("is_active", True):
        return None
    return user


def require_auth(fn):
    """Protect a Flask endpoint so only valid JWT-authenticated users may call it."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if user is None:
            return jsonify({"success": False, "error": "Authentication required"}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper
