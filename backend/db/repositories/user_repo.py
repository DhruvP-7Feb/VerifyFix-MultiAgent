"""
User, RefreshToken, and encrypted UserIntegration repository.

Supports PostgreSQL/SQLAlchemy cleanly and includes an in-memory store ONLY
when the database is in fallback mode (e.g., local dev without Docker).
"""

import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import select

from db.engine import get_session, is_fallback
from db.models import RefreshToken, User, UserIntegration
from services.auth_service import decrypt_token, encrypt_token, mask_token

logger = logging.getLogger("verifyfix.db.user_repo")

# In-memory fallback (active only when DB is unreachable and ALLOW_DB_FALLBACK=true)
_mem_lock = threading.RLock()
_mem_users: Dict[str, Dict[str, Any]] = {}
_mem_users_by_email: Dict[str, str] = {}
_mem_refresh: Dict[str, Dict[str, Any]] = {}
_mem_integrations: Dict[str, Dict[str, Any]] = {}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _user_to_dict(user: User, *, include_hash: bool = False) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "github_id": user.github_id,
        "github_login": user.github_login,
        "avatar_url": user.avatar_url,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }
    if include_hash:
        data["password_hash"] = user.password_hash
    return data


def _public_user(data: Dict[str, Any]) -> Dict[str, Any]:
    clean = dict(data)
    clean.pop("password_hash", None)
    return clean


def create_user(
    *,
    email: str,
    password_hash: str,
    name: str,
    role: str = "user",
) -> Dict[str, Any]:
    email_norm = email.strip().lower()
    if is_fallback():
        with _mem_lock:
            if email_norm in _mem_users_by_email:
                raise ValueError("Email already registered")
            uid = str(uuid.uuid4())
            rec = {
                "id": uid,
                "email": email_norm,
                "password_hash": password_hash,
                "github_id": None,
                "github_login": None,
                "name": name.strip() or email_norm.split("@")[0],
                "avatar_url": None,
                "role": role,
                "is_active": True,
                "created_at": _utcnow().isoformat(),
            }
            _mem_users[uid] = rec
            _mem_users_by_email[email_norm] = uid
            return _public_user(rec)

    with get_session() as session:
        existing = session.execute(
            select(User).where(User.email == email_norm)
        ).scalar_one_or_none()
        if existing is not None:
            raise ValueError("Email already registered")

        user = User(
            email=email_norm,
            password_hash=password_hash,
            name=name.strip() or email_norm.split("@")[0],
            role=role,
            is_active=True,
        )
        session.add(user)
        session.flush()
        return _user_to_dict(user)


def get_user_by_email(email: str, *, include_hash: bool = False) -> Optional[Dict[str, Any]]:
    email_norm = email.strip().lower()
    if is_fallback():
        with _mem_lock:
            uid = _mem_users_by_email.get(email_norm)
            rec = _mem_users.get(uid) if uid else None
            if not rec:
                return None
            return dict(rec) if include_hash else _public_user(rec)

    with get_session() as session:
        user = session.execute(
            select(User).where(User.email == email_norm)
        ).scalar_one_or_none()
        return _user_to_dict(user, include_hash=include_hash) if user else None


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    if not user_id:
        return None
    if is_fallback():
        with _mem_lock:
            rec = _mem_users.get(user_id)
            return _public_user(rec) if rec else None

    with get_session() as session:
        user = session.get(User, user_id)
        return _user_to_dict(user) if user else None


def upsert_demo_user(email: str = "demo@verifyfix.local", name: str = "VerifyFix Demo User") -> Dict[str, Any]:
    existing = get_user_by_email(email)
    if existing is not None:
        return existing
    return create_user(
        email=email,
        password_hash="",  # Demo login uses dedicated feature-flagged endpoint
        name=name,
        role="user",
    )


# ---------------------------------------------------------------------------
# Refresh Tokens
# ---------------------------------------------------------------------------

def save_refresh_token(user_id: str, token_hash: str, expires_at: datetime) -> None:
    if is_fallback():
        with _mem_lock:
            _mem_refresh[token_hash] = {
                "user_id": user_id,
                "token_hash": token_hash,
                "expires_at": expires_at,
                "revoked_at": None,
            }
        return

    with get_session() as session:
        session.add(
            RefreshToken(
                user_id=user_id,
                token_hash=token_hash,
                expires_at=expires_at,
            )
        )


def get_active_refresh_token(token_hash: str) -> Optional[Dict[str, Any]]:
    now = _utcnow()
    if is_fallback():
        with _mem_lock:
            rec = _mem_refresh.get(token_hash)
            if not rec or rec["revoked_at"] is not None or rec["expires_at"] <= now:
                return None
            return dict(rec)

    with get_session() as session:
        row = session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        ).scalar_one_or_none()
        if row is None or row.revoked_at is not None:
            return None
        exp = row.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            return None
        return {
            "id": row.id,
            "user_id": row.user_id,
            "token_hash": row.token_hash,
            "expires_at": exp,
        }


def revoke_refresh_token(token_hash: str) -> None:
    now = _utcnow()
    if is_fallback():
        with _mem_lock:
            rec = _mem_refresh.get(token_hash)
            if rec:
                rec["revoked_at"] = now
        return

    with get_session() as session:
        row = session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        ).scalar_one_or_none()
        if row is not None and row.revoked_at is None:
            row.revoked_at = now


# ---------------------------------------------------------------------------
# Encrypted GitHub Integrations (PAT / OAuth)
# ---------------------------------------------------------------------------

def save_github_pat(
    user_id: str,
    raw_pat: str,
    *,
    auth_method: str = "pat",
    scopes: Optional[str] = None,
) -> Dict[str, Any]:
    encrypted = encrypt_token(raw_pat)
    last4 = raw_pat[-4:] if len(raw_pat) >= 4 else raw_pat
    now = _utcnow()

    if is_fallback():
        with _mem_lock:
            _mem_integrations[user_id] = {
                "provider": "github",
                "auth_method": auth_method,
                "encrypted_access_token": encrypted,
                "token_last4": last4,
                "scopes": scopes,
                "updated_at": now.isoformat(),
            }
        return {
            "connected": True,
            "provider": "github",
            "auth_method": auth_method,
            "masked_token": mask_token(last4),
            "scopes": scopes,
        }

    with get_session() as session:
        row = session.execute(
            select(UserIntegration).where(
                UserIntegration.user_id == user_id,
                UserIntegration.provider == "github",
            )
        ).scalar_one_or_none()
        if row is None:
            row = UserIntegration(
                user_id=user_id,
                provider="github",
                auth_method=auth_method,
                encrypted_access_token=encrypted,
                token_last4=last4,
                scopes=scopes,
            )
            session.add(row)
        else:
            row.auth_method = auth_method
            row.encrypted_access_token = encrypted
            row.token_last4 = last4
            row.scopes = scopes
            row.updated_at = now

    return {
        "connected": True,
        "provider": "github",
        "auth_method": auth_method,
        "masked_token": mask_token(last4),
        "scopes": scopes,
    }


def get_github_integration_summary(user_id: str) -> Dict[str, Any]:
    if is_fallback():
        with _mem_lock:
            rec = _mem_integrations.get(user_id)
            if not rec:
                return {"connected": False, "provider": "github"}
            return {
                "connected": True,
                "provider": "github",
                "auth_method": rec["auth_method"],
                "masked_token": mask_token(rec["token_last4"]),
                "scopes": rec.get("scopes"),
            }

    with get_session() as session:
        row = session.execute(
            select(UserIntegration).where(
                UserIntegration.user_id == user_id,
                UserIntegration.provider == "github",
            )
        ).scalar_one_or_none()
        if row is None:
            return {"connected": False, "provider": "github"}
        return {
            "connected": True,
            "provider": "github",
            "auth_method": row.auth_method,
            "masked_token": mask_token(row.token_last4),
            "scopes": row.scopes,
        }


def get_decrypted_github_token(user_id: str) -> Optional[str]:
    if is_fallback():
        with _mem_lock:
            rec = _mem_integrations.get(user_id)
            return decrypt_token(rec["encrypted_access_token"]) if rec else None

    with get_session() as session:
        row = session.execute(
            select(UserIntegration).where(
                UserIntegration.user_id == user_id,
                UserIntegration.provider == "github",
            )
        ).scalar_one_or_none()
        return decrypt_token(row.encrypted_access_token) if row else None


def delete_github_integration(user_id: str) -> bool:
    if is_fallback():
        with _mem_lock:
            return _mem_integrations.pop(user_id, None) is not None

    with get_session() as session:
        row = session.execute(
            select(UserIntegration).where(
                UserIntegration.user_id == user_id,
                UserIntegration.provider == "github",
            )
        ).scalar_one_or_none()
        if row is None:
            return False
        session.delete(row)
        return True
