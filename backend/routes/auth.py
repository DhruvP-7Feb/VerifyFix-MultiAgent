"""
Local JWT Authentication & Encrypted GitHub PAT Integration Routes (Phase B).

Endpoints:
  POST   /api/auth/register              Create local account & issue JWT cookies
  POST   /api/auth/login                 Authenticate local account & issue JWT cookies
  POST   /api/auth/demo-login            Feature-flagged dev demo login (ALLOW_DEMO_AUTH)
  POST   /api/auth/refresh               Rotate refresh token & issue fresh JWT cookies
  POST   /api/auth/logout                Revoke refresh token & clear auth cookies
  GET    /api/auth/me                    Return current user + masked GitHub integration
  POST   /api/integrations/github/pat    Encrypt and link a GitHub PAT to the user
  DELETE /api/integrations/github/pat    Remove the user's linked GitHub PAT
"""

import logging
import re

import requests as http_requests
from flask import Blueprint, g, jsonify, make_response, request

from config import config
from db.repositories import user_repo
from services.auth_service import (
    REFRESH_COOKIE_NAME,
    clear_auth_cookies,
    create_access_token,
    create_refresh_token,
    hash_password,
    hash_token,
    require_auth,
    set_auth_cookies,
    verify_password,
)

logger = logging.getLogger("verifyfix.routes.auth")

auth_bp = Blueprint("auth", __name__)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _issue_session_response(user: dict, status_code: int = 200):
    access_token = create_access_token(user["id"], user.get("email"), user.get("role", "user"))
    raw_refresh, refresh_hash, refresh_exp = create_refresh_token()
    user_repo.save_refresh_token(user["id"], refresh_hash, refresh_exp)
    github_summary = user_repo.get_github_integration_summary(user["id"])

    resp = make_response(
        jsonify({
            "success": True,
            "user": user,
            "github": github_summary,
            # Returned for non-cookie CLI/API clients; browser UI relies on HttpOnly cookies
            "access_token": access_token,
        }),
        status_code,
    )
    return set_auth_cookies(resp, access_token, raw_refresh)


@auth_bp.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    name = str(data.get("name") or "").strip()

    if not _EMAIL_RE.match(email):
        return jsonify({"success": False, "error": "Please enter a valid email address."}), 400
    if len(password) < 8:
        return jsonify({"success": False, "error": "Password must be at least 8 characters."}), 400

    try:
        user = user_repo.create_user(
            email=email,
            password_hash=hash_password(password),
            name=name or email.split("@")[0],
        )
    except ValueError:
        return jsonify({"success": False, "error": "An account with this email already exists."}), 409

    return _issue_session_response(user, status_code=201)


@auth_bp.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")

    if not email or not password:
        return jsonify({"success": False, "error": "Email and password are required."}), 400

    user = user_repo.get_user_by_email(email, include_hash=True)
    if user is None or not user.get("is_active", True):
        return jsonify({"success": False, "error": "Invalid email or password."}), 401
    if not verify_password(password, user.get("password_hash")):
        return jsonify({"success": False, "error": "Invalid email or password."}), 401

    user.pop("password_hash", None)
    return _issue_session_response(user, status_code=200)


@auth_bp.route("/api/auth/demo-login", methods=["POST"])
def demo_login():
    if not config.ALLOW_DEMO_AUTH:
        return jsonify({"success": False, "error": "Demo authentication is disabled."}), 403
    user = user_repo.upsert_demo_user()
    return _issue_session_response(user, status_code=200)


@auth_bp.route("/api/auth/refresh", methods=["POST"])
def refresh():
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw_refresh and request.is_json:
        raw_refresh = (request.get_json(silent=True) or {}).get("refresh_token")

    if not raw_refresh:
        return jsonify({"success": False, "error": "Refresh token missing."}), 401

    old_hash = hash_token(raw_refresh)
    token_record = user_repo.get_active_refresh_token(old_hash)
    if token_record is None:
        resp = make_response(jsonify({"success": False, "error": "Invalid or expired refresh token."}), 401)
        return clear_auth_cookies(resp)

    user = user_repo.get_user_by_id(token_record["user_id"])
    if user is None or not user.get("is_active", True):
        user_repo.revoke_refresh_token(old_hash)
        resp = make_response(jsonify({"success": False, "error": "Account inactive."}), 401)
        return clear_auth_cookies(resp)

    # Rotate: revoke old refresh token before issuing a new pair
    user_repo.revoke_refresh_token(old_hash)
    return _issue_session_response(user, status_code=200)


@auth_bp.route("/api/auth/logout", methods=["POST"])
def logout():
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if raw_refresh:
        user_repo.revoke_refresh_token(hash_token(raw_refresh))

    resp = make_response(jsonify({"success": True, "message": "Signed out."}), 200)
    return clear_auth_cookies(resp)


@auth_bp.route("/api/auth/me", methods=["GET"])
@require_auth
def me():
    user = g.current_user
    github_summary = user_repo.get_github_integration_summary(user["id"])
    return jsonify({
        "success": True,
        "user": user,
        "github": github_summary,
    }), 200


@auth_bp.route("/api/integrations/github/pat", methods=["POST"])
@require_auth
def link_github_pat():
    data = request.get_json(silent=True) or {}
    raw_pat = str(data.get("token") or "").strip()
    verify_online = bool(data.get("verify", True))

    if len(raw_pat) < 10:
        return jsonify({"success": False, "error": "Invalid GitHub Personal Access Token."}), 400

    scopes = None
    github_login = None
    if verify_online:
        try:
            gh_res = http_requests.get(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"token {raw_pat}",
                    "Accept": "application/vnd.github.v3+json",
                    "User-Agent": "VerifyFix-App",
                },
                timeout=6,
            )
            if gh_res.status_code == 401:
                return jsonify({"success": False, "error": "GitHub rejected this token (401 Unauthorized)."}), 400
            if gh_res.status_code == 200:
                scopes = gh_res.headers.get("X-OAuth-Scopes")
                github_login = gh_res.json().get("login")
        except Exception as exc:
            logger.warning(f"Could not verify PAT with GitHub API (storing anyway): {exc}")

    summary = user_repo.save_github_pat(
        g.current_user["id"],
        raw_pat,
        auth_method="pat",
        scopes=scopes,
    )
    if github_login:
        summary["github_login"] = github_login

    return jsonify({"success": True, "github": summary}), 200


@auth_bp.route("/api/integrations/github/pat", methods=["DELETE"])
@require_auth
def unlink_github_pat():
    deleted = user_repo.delete_github_integration(g.current_user["id"])
    return jsonify({
        "success": True,
        "deleted": deleted,
        "github": {"connected": False, "provider": "github"},
    }), 200
