"""
Phase B Unit Tests: Local JWT Authentication, Refresh Rotation,
Encrypted GitHub PAT Storage, and Per-User Scan Ownership.
"""

import os
import sys

import pytest
from flask import Flask

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from db.engine import init_db, reset_db, get_session  # noqa: E402
from db.models import UserIntegration  # noqa: E402
from db.repositories import scan_repo, user_repo  # noqa: E402
from routes.auth import auth_bp  # noqa: E402
from services.auth_service import (  # noqa: E402
    create_access_token,
    decode_access_token,
    decrypt_token,
    encrypt_token,
    hash_password,
    verify_password,
)


@pytest.fixture
def auth_app():
    init_db("sqlite:///:memory:", allow_fallback=False, create_tables=True)
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.register_blueprint(auth_bp)
    yield app
    reset_db()


@pytest.fixture
def client(auth_app):
    return auth_app.test_client()


class TestAuthPrimitives:
    def test_password_hash_and_verify(self):
        pw_hash = hash_password("strong-pass-123")
        assert pw_hash != "strong-pass-123"
        assert verify_password("strong-pass-123", pw_hash) is True
        assert verify_password("wrong-pass", pw_hash) is False

    def test_jwt_round_trip(self):
        token = create_access_token("user-1", "a@b.com", "user")
        payload = decode_access_token(token)
        assert payload is not None
        assert payload["sub"] == "user-1"
        assert payload["email"] == "a@b.com"
        assert payload["type"] == "access"
        assert decode_access_token("invalid.jwt.token") is None

    def test_fernet_encrypt_decrypt(self):
        raw = "ghp_1234567890abcdef"
        cipher = encrypt_token(raw)
        assert raw not in cipher
        assert decrypt_token(cipher) == raw


class TestAuthEndpoints:
    def test_register_me_refresh_logout_flow(self, client):
        # 1. Unauthenticated /me fails
        assert client.get("/api/auth/me").status_code == 401

        # 2. Register
        reg = client.post("/api/auth/register", json={
            "name": "Alice",
            "email": "alice@example.com",
            "password": "password123",
        })
        assert reg.status_code == 201
        data = reg.get_json()
        assert data["user"]["email"] == "alice@example.com"
        assert "password_hash" not in data["user"]
        alice_id = data["user"]["id"]

        # 3. Duplicate email rejected
        dup = client.post("/api/auth/register", json={
            "email": "alice@example.com",
            "password": "password123",
        })
        assert dup.status_code == 409

        # 4. /me works via HttpOnly cookie
        me = client.get("/api/auth/me")
        assert me.status_code == 200
        assert me.get_json()["user"]["id"] == alice_id

        # 5. Refresh rotates token
        ref = client.post("/api/auth/refresh")
        assert ref.status_code == 200
        assert ref.get_json()["user"]["id"] == alice_id

        # 6. Logout revokes refresh & clears cookie
        out = client.post("/api/auth/logout")
        assert out.status_code == 200
        assert client.get("/api/auth/me").status_code == 401
        assert client.post("/api/auth/refresh").status_code == 401

    def test_login_invalid_and_valid(self, client):
        client.post("/api/auth/register", json={
            "email": "bob@example.com",
            "password": "bobpassword",
        })
        client.post("/api/auth/logout")

        bad = client.post("/api/auth/login", json={
            "email": "bob@example.com",
            "password": "wrong",
        })
        assert bad.status_code == 401

        ok = client.post("/api/auth/login", json={
            "email": "bob@example.com",
            "password": "bobpassword",
        })
        assert ok.status_code == 200
        assert ok.get_json()["user"]["email"] == "bob@example.com"

    def test_demo_login(self, client):
        resp = client.post("/api/auth/demo-login")
        assert resp.status_code == 200
        assert resp.get_json()["user"]["email"] == "demo@verifyfix.local"

    def test_github_pat_encrypted_and_never_returned_raw(self, client):
        reg = client.post("/api/auth/register", json={
            "email": "pat@example.com",
            "password": "password123",
        })
        uid = reg.get_json()["user"]["id"]
        raw_pat = "ghp_superSecretTokenValue9876"

        link = client.post("/api/integrations/github/pat", json={
            "token": raw_pat,
            "verify": False,
        })
        assert link.status_code == 200
        body = link.get_json()["github"]
        assert body["connected"] is True
        assert body["masked_token"].endswith("9876")
        assert raw_pat not in str(body)

        # Verify raw PAT is NOT stored in plaintext in DB
        with get_session() as session:
            row = session.query(UserIntegration).filter_by(user_id=uid).one()
            assert raw_pat not in row.encrypted_access_token
            assert row.token_last4 == "9876"

        # Verify server-side decryption works
        assert user_repo.get_decrypted_github_token(uid) == raw_pat

        # Verify unlink removes it
        unlink = client.delete("/api/integrations/github/pat")
        assert unlink.status_code == 200
        assert user_repo.get_decrypted_github_token(uid) is None

    def test_scan_ownership_filtering(self, client):
        u1 = user_repo.create_user(email="u1@example.com", password_hash="x", name="U1")
        u2 = user_repo.create_user(email="u2@example.com", password_hash="x", name="U2")

        scan_repo.save_scan("s1", {"repo_owner": "a", "repo_name": "b", "user_id": u1["id"]})
        scan_repo.save_scan("s2", {"repo_owner": "c", "repo_name": "d", "user_id": u2["id"]})

        assert scan_repo.get_scan_owner("s1") == u1["id"]
        assert list(scan_repo.list_scans(user_id=u1["id"]).keys()) == ["s1"]
        assert list(scan_repo.list_scans(user_id=u2["id"]).keys()) == ["s2"]
