"""User management, roles, LDAP and Entra ID sign-in (#166) over real HTTP routing."""
import asyncio
import json
import os
import time
from urllib.parse import parse_qs, urlparse

os.environ.setdefault("SECRET_KEY", "user-management-tests-only-not-a-production-secret")

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.auth.jwt_handler import create_access_token
from backend.auth.password import hash_password
from backend.config import settings
from backend.database import Base, get_db
from backend.models import AuthAuditEvent, Setting, User
from backend.routers import auth, auth_providers, users
from backend.services import entra_auth, ldap_auth
from backend.services.access_control import role_allows, sanitize_details

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
REDIRECT = "https://lanlens.example.com/base/api/auth/entra/callback"
ADMIN_GROUP = "99999999-0000-0000-0000-000000000001"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(settings, "api_token", "")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    with sessions() as db:
        db.add(User(username="admin", password_hash=hash_password("admin-password"),
                    force_password_change=False, role="admin"))
        db.commit()
    app = FastAPI()
    for router in (auth.router, users.router, auth_providers.router):
        app.include_router(router)

    def database():
        with sessions() as db:
            yield db
    app.dependency_overrides[get_db] = database

    def ok(_: User = Depends(get_current_user)):
        return {"ok": True}
    app.add_api_route("/api/devices", ok, methods=["GET"])
    app.add_api_route("/api/devices/{device_id}", ok, methods=["PUT"])
    app.add_api_route("/api/devices/{device_id}/mark-viewed", ok, methods=["POST"])
    app.add_api_route("/api/scan/start", ok, methods=["POST"])
    app.add_api_route("/api/settings/ui", ok, methods=["PUT"])
    client = TestClient(app)
    yield client, sessions
    client.close()
    engine.dispose()


def as_user(username):
    return {"Authorization": "Bearer " + create_access_token(username)}


def enable(sessions, *keys):
    with sessions() as db:
        for key in keys:
            db.merge(Setting(key=key, value="true"))
        db.commit()


def audit_actions(sessions):
    with sessions() as db:
        return [row.action for row in db.query(AuthAuditEvent).order_by(AuthAuditEvent.id)]


# ── Role policy ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("role,method,path,allowed", [
    ("viewer", "GET", "/api/devices", True),
    ("viewer", "PUT", "/api/devices/{device_id}", False),
    ("viewer", "POST", "/api/devices/{device_id}/mark-viewed", True),
    ("viewer", "POST", "/api/scan/start", False),
    ("viewer", "GET", "/api/credentials", False),
    ("viewer", "GET", "/api/users", False),
    ("operator", "PUT", "/api/devices/{device_id}", True),
    ("operator", "POST", "/api/scan/start", True),
    ("operator", "POST", "/api/vsphere/discover", True),
    ("operator", "PUT", "/api/vsphere/connection", False),
    ("operator", "PUT", "/api/settings/ui", False),
    ("operator", "GET", "/api/settings", True),
    ("operator", "POST", "/api/users", False),
    ("operator", "GET", "/api/admin/export/settings", False),
    ("admin", "POST", "/api/users", True),
])
def test_role_policy(role, method, path, allowed):
    assert role_allows(role, method, path) is allowed


def test_audit_details_never_keep_secret_values():
    clean = sanitize_details({"bind_password": "hunter2", "changed": ["server_url"], "client_secret": ""})
    assert clean == {"bind_password_changed": True, "changed": ["server_url"], "client_secret_changed": False}
    assert "hunter2" not in json.dumps(clean)


# ── User management ─────────────────────────────────────────────────────────

def test_user_management_is_hidden_until_enabled(env):
    client, sessions = env
    assert client.get("/api/users", headers=as_user("admin")).status_code == 404
    enable(sessions, "user_management_enabled")
    assert client.get("/api/users", headers=as_user("admin")).status_code == 200


def test_password_update_endpoints_reject_overlong_utf8_passwords(env):
    client, sessions = env
    enable(sessions, "user_management_enabled")
    admin = as_user("admin")
    password = "ä" * 37
    assert client.post("/api/users", headers=admin, json={
        "username": "toolong", "password": password, "role": "viewer",
    }).status_code == 400
    assert client.post("/api/auth/change-password", headers=admin, json={
        "current_password": "admin-password", "new_password": password,
    }).status_code == 400
    with sessions() as db:
        admin_id = db.query(User).filter_by(username="admin").one().id
    assert client.post(f"/api/users/{admin_id}/reset-password", headers=admin, json={
        "new_password": password,
    }).status_code == 400
    assert client.post("/api/auth/login", json={
        "username": "admin", "password": "admin-password",
    }).status_code == 200


def test_admin_manages_users_and_roles_are_enforced(env):
    client, sessions = env
    enable(sessions, "user_management_enabled")
    admin = as_user("admin")
    created = client.post("/api/users", headers=admin, json={
        "username": "viewer1", "password": "viewer-password", "role": "viewer", "force_password_change": False,
    })
    assert created.status_code == 201, created.text
    viewer_id = created.json()["id"]
    assert "viewer-password" not in created.text and "password_hash" not in created.json()

    viewer = as_user("viewer1")
    assert client.get("/api/devices", headers=viewer).status_code == 200
    assert client.post("/api/devices/1/mark-viewed", headers=viewer).status_code == 200
    assert client.put("/api/devices/1", headers=viewer).status_code == 403
    assert client.post("/api/scan/start", headers=viewer).status_code == 403
    assert client.get("/api/users", headers=viewer).status_code == 403

    assert client.patch(f"/api/users/{viewer_id}", headers=admin, json={"role": "operator"}).status_code == 200
    assert client.put("/api/devices/1", headers=viewer).status_code == 200
    assert client.post("/api/scan/start", headers=viewer).status_code == 200
    assert client.put("/api/settings/ui", headers=viewer).status_code == 403

    assert client.post(f"/api/users/{viewer_id}/deactivate", headers=admin).json()["is_active"] is False
    assert client.get("/api/devices", headers=viewer).status_code == 401
    login = client.post("/api/auth/login", json={"username": "viewer1", "password": "viewer-password"})
    assert login.status_code == 403
    assert client.post(f"/api/users/{viewer_id}/reactivate", headers=admin).json()["is_active"] is True
    assert client.get("/api/devices", headers=viewer).status_code == 200

    reset = client.post(f"/api/users/{viewer_id}/reset-password", headers=admin,
                        json={"new_password": "another-password", "force_password_change": True})
    assert reset.status_code == 200
    assert client.post("/api/auth/login", json={"username": "viewer1", "password": "another-password"}).json()[
        "force_password_change"] is True

    assert audit_actions(sessions) == [
        "user.created", "user.role_changed", "user.deactivated", "user.reactivated", "user.password_reset",
    ]
    with sessions() as db:
        details = " ".join(row.details_json or "" for row in db.query(AuthAuditEvent))
    assert "viewer-password" not in details and "another-password" not in details


def test_last_local_admin_and_self_are_protected(env):
    client, sessions = env
    enable(sessions, "user_management_enabled")
    admin = as_user("admin")
    with sessions() as db:
        admin_id = db.query(User).filter_by(username="admin").one().id
    assert client.post(f"/api/users/{admin_id}/deactivate", headers=admin).status_code == 400
    assert client.patch(f"/api/users/{admin_id}", headers=admin, json={"role": "viewer"}).status_code == 409
    second = client.post("/api/users", headers=admin, json={
        "username": "admin2", "password": "admin2-password", "role": "admin", "force_password_change": False,
    }).json()
    assert client.post(f"/api/users/{second['id']}/deactivate", headers=admin).status_code == 200
    assert client.patch(f"/api/users/{admin_id}", headers=admin, json={"role": "viewer"}).status_code == 409


# ── LDAP ────────────────────────────────────────────────────────────────────

LDAP_CONFIG = {
    "server_url": "ldaps://dc.example.com",
    "bind_dn": "CN=svc,DC=example,DC=com",
    "bind_password": "service-secret",
    "user_base_dn": "DC=example,DC=com",
    "role_mappings": [{"group": "CN=LanLens Admins,OU=Groups,DC=example,DC=com", "role": "admin"},
                      {"group": "CN=Staff,DC=example,DC=com", "role": "viewer"}],
}


def test_ldap_group_mapping_prefers_highest_role():
    config = ldap_auth.validate_config(LDAP_CONFIG)
    groups = ["cn=staff, dc=example, dc=com", "CN=LanLens Admins,OU=Groups,DC=example,DC=com"]
    assert ldap_auth.map_groups_to_role(groups, config) == "admin"
    assert ldap_auth.map_groups_to_role(["CN=Other,DC=example,DC=com"], config) is None
    assert ldap_auth.map_groups_to_role([], {**config, "default_role": "viewer"}) == "viewer"


def test_ldap_requires_feature_and_successful_test_then_signs_in(env, monkeypatch):
    client, sessions = env
    admin = as_user("admin")
    assert client.get("/api/auth-providers/ldap", headers=admin).status_code == 404
    enable(sessions, "ldap_enabled")

    assert client.put("/api/auth-providers/ldap", headers=admin, json={**LDAP_CONFIG, "enabled": True}).status_code == 409

    monkeypatch.setattr(ldap_auth, "run_test", lambda config, password, username="", pw="": {
        "ok": password == "service-secret", "message": "ok", "steps": [], "tested_user": username or None,
        "mapped_role": "admin" if username else None})
    tested = client.post("/api/auth-providers/ldap/test", headers=admin, json={**LDAP_CONFIG, "test_username": "jdoe"})
    assert tested.json()["ok"] is True
    saved = client.put("/api/auth-providers/ldap", headers=admin, json={**LDAP_CONFIG, "enabled": True})
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["active"] is True and body["bind_password_configured"] is True
    assert "service-secret" not in saved.text
    with sessions() as db:
        assert "service-secret" not in (db.get(Setting, "ldap_bind_password").value or "")
    assert client.get("/api/auth/providers").json() == {"local": True, "ldap": True, "entra": False}

    calls = []

    def fake_authenticate(config, bind_password, username, password):
        calls.append(username)
        if password != "directory-password":
            return None
        return ldap_auth.LdapIdentity(username=username.lower(), dn="CN=John,DC=example,DC=com",
                                      display_name="John Doe", email="john@example.com",
                                      groups=["CN=Staff,DC=example,DC=com"], role="viewer")
    monkeypatch.setattr(ldap_auth, "authenticate", fake_authenticate)

    assert client.post("/api/auth/login", json={"username": "jdoe", "password": "wrong"}).status_code == 401
    login = client.post("/api/auth/login", json={"username": "JDoe", "password": "directory-password"})
    assert login.status_code == 200, login.text
    with sessions() as db:
        user = db.query(User).filter_by(username="jdoe").one()
        assert (user.auth_source, user.role, user.display_name) == ("ldap", "viewer", "John Doe")
        assert user.password_hash == "!external"
    ldap_session = {"Authorization": "Bearer " + login.json()["access_token"]}
    assert client.get("/api/auth/me", headers=ldap_session).json()["role"] == "viewer"
    assert client.post("/api/auth/change-password", headers=ldap_session,
                       json={"current_password": "x", "new_password": "yyyyyyyy"}).status_code in {400, 403}

    # Local accounts are never looked up in the directory (administrator fallback).
    assert client.post("/api/auth/login", json={"username": "admin", "password": "admin-password"}).status_code == 200
    assert "admin" not in calls

    # Turning the feature off disables the integration and its sessions, not local admins.
    with sessions() as db:
        db.merge(Setting(key="ldap_enabled", value="false"))
        db.commit()
    assert client.get("/api/auth/me", headers=ldap_session).status_code == 401
    assert client.post("/api/auth/login", json={"username": "jdoe", "password": "directory-password"}).status_code == 401
    assert client.get("/api/auth-providers/ldap", headers=admin).status_code == 404
    assert client.get("/api/auth/me", headers=admin).status_code == 200

    actions = audit_actions(sessions)
    assert {"ldap.tested", "ldap.sign_in_enabled", "ldap.config_updated", "user.provisioned"} <= set(actions)
    with sessions() as db:
        assert all("service-secret" not in (row.details_json or "") for row in db.query(AuthAuditEvent))


def test_ldap_account_without_role_is_denied(env, monkeypatch):
    client, sessions = env
    enable(sessions, "ldap_enabled")
    with sessions() as db:
        db.merge(Setting(key="ldap_config", value=json.dumps({**ldap_auth.validate_config(LDAP_CONFIG), "enabled": True})))
        db.commit()

    def denied(*_args):
        raise ldap_auth.LdapRoleDenied("nobody")
    monkeypatch.setattr(ldap_auth, "authenticate", denied)
    assert client.post("/api/auth/login", json={"username": "nobody", "password": "pw"}).status_code == 403
    with sessions() as db:
        assert db.query(User).filter_by(username="nobody").first() is None


# ── Entra ID ────────────────────────────────────────────────────────────────

@pytest.fixture
def signing_key():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": "test-kid", "use": "sig"})
    return private_key, {"keys": [jwk]}


METADATA = {
    "authorization_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
    "token_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
    "jwks_uri": f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys",
    "issuer": f"https://login.microsoftonline.com/{TENANT}/v2.0",
}


def id_token(private_key, nonce, **claims):
    now = int(time.time())
    payload = {"iss": METADATA["issuer"], "aud": CLIENT, "sub": "subject", "iat": now, "exp": now + 600,
               "nonce": nonce, "oid": "object-1", "tid": TENANT, "preferred_username": "Jane@Example.com",
               "name": "Jane", "groups": [ADMIN_GROUP]}
    payload.update(claims)
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "test-kid"})


def test_entra_config_validation():
    base = {"tenant_id": TENANT, "client_id": CLIENT, "redirect_uri": REDIRECT, "default_role": "viewer"}
    assert entra_auth.validate_config({**base, "enabled": True})["enabled"] is True
    for bad in ({"tenant_id": "common"}, {"client_id": "not-a-guid"},
                {"redirect_uri": "http://lanlens.example.com/api/auth/entra/callback"},
                {"redirect_uri": "https://lanlens.example.com/callback"}):
        with pytest.raises(ValueError):
            entra_auth.validate_config({**base, **bad})
    assert entra_auth.app_root_from_redirect(REDIRECT) == "https://lanlens.example.com/base"


def test_entra_id_token_validation(signing_key, monkeypatch):
    private_key, jwks = signing_key

    async def fake_jwks(_uri, force=False):
        return jwks
    monkeypatch.setattr(entra_auth, "fetch_jwks", fake_jwks)
    config = {"client_id": CLIENT}
    claims = asyncio.run(entra_auth.validate_id_token(id_token(private_key, "n1"), METADATA, config, "n1"))
    assert claims["oid"] == "object-1"
    for token, nonce in ((id_token(private_key, "n1"), "other"),
                         (id_token(private_key, "n1", aud="someone-else"), "n1"),
                         (id_token(private_key, "n1", iss="https://evil.example/v2.0"), "n1"),
                         (id_token(private_key, "n1", exp=int(time.time()) - 3600), "n1")):
        with pytest.raises(entra_auth.EntraError):
            asyncio.run(entra_auth.validate_id_token(token, METADATA, config, nonce))
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(entra_auth.EntraError):
        asyncio.run(entra_auth.validate_id_token(id_token(other_key, "n1"), METADATA, config, "n1"))


def test_entra_role_mapping_and_overage():
    config = {"role_mappings": [{"group": ADMIN_GROUP, "role": "admin"}, {"group": "LanLens.Viewer", "role": "viewer"}],
              "default_role": ""}
    claims = {"oid": "o", "tid": TENANT, "preferred_username": "a@example.com"}
    assert entra_auth.identity_from_claims({**claims, "roles": ["LanLens.Viewer"]}, config).role == "viewer"
    assert entra_auth.identity_from_claims({**claims, "groups": [ADMIN_GROUP], "roles": ["LanLens.Viewer"]},
                                           config).role == "admin"
    with pytest.raises(entra_auth.EntraError) as exc:
        entra_auth.identity_from_claims({**claims, "_claim_names": {"groups": "src1"}}, config)
    assert exc.value.code == "group_overage"


def test_entra_sign_in_flow(env, signing_key, monkeypatch):
    client, sessions = env
    private_key, jwks = signing_key
    enable(sessions, "entra_enabled")
    admin = as_user("admin")
    config = {"tenant_id": TENANT, "client_id": CLIENT, "redirect_uri": REDIRECT,
              "role_mappings": [{"group": ADMIN_GROUP, "role": "operator"}], "client_secret": "app-secret"}
    assert client.put("/api/auth-providers/entra", headers=admin, json={**config, "enabled": True}).status_code == 409
    assert client.put("/api/auth-providers/entra", headers=admin, json=config).status_code == 200

    exchanged = {}

    async def fake_metadata(_tenant):
        return METADATA

    async def fake_jwks(_uri, force=False):
        return jwks

    async def fake_exchange(metadata, cfg, secret, code, verifier):
        exchanged.update(secret=secret, code=code, verifier=verifier)
        return id_token(private_key, exchanged["nonce"])
    monkeypatch.setattr(entra_auth, "fetch_metadata", fake_metadata)
    monkeypatch.setattr(entra_auth, "fetch_jwks", fake_jwks)
    monkeypatch.setattr(entra_auth, "exchange_code", fake_exchange)

    def start(mode, headers=None):
        response = client.get(f"/api/auth/entra/start?mode={mode}", headers=headers or {}, follow_redirects=False)
        assert response.status_code == 302, response.text
        query = parse_qs(urlparse(response.headers["location"]).query)
        assert query["code_challenge_method"] == ["S256"] and query["redirect_uri"] == [REDIRECT]
        exchanged["nonce"] = query["nonce"][0]
        return query["state"][0]

    # Sign-in is not active yet: login start is hidden, but an admin can test.
    assert client.get("/api/auth/entra/start", follow_redirects=False).status_code == 404
    client.cookies.set("lanlens_session", create_access_token("admin"))
    state = start("test")
    tested = client.get(f"/api/auth/entra/callback?code=c1&state={state}", follow_redirects=False)
    assert tested.headers["location"] == "https://lanlens.example.com/base/settings?entra_test=ok"
    assert exchanged["secret"] == "app-secret"
    client.cookies.clear()

    enabled = client.put("/api/auth-providers/entra", headers=admin, json={**config, "enabled": True})
    assert enabled.status_code == 200, enabled.text
    assert "app-secret" not in enabled.text and enabled.json()["client_secret_configured"] is True
    with sessions() as db:
        assert db.query(User).filter_by(username="jane@example.com").first() is None  # test created no account

    # Forged state is rejected.
    start("login")
    forged = client.get("/api/auth/entra/callback?code=c2&state=forged", follow_redirects=False)
    assert "sso_error=state_mismatch" in forged.headers["location"]

    state = start("login")
    done = client.get(f"/api/auth/entra/callback?code=c3&state={state}", follow_redirects=False)
    assert done.headers["location"] == "https://lanlens.example.com/base/"
    me = client.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["role"] == "operator" and me.json()["auth_source"] == "entra"
    with sessions() as db:
        user = db.query(User).filter_by(username="jane@example.com").one()
        assert user.external_id == f"{TENANT}:object-1"

    # Deactivated accounts cannot sign in again.
    with sessions() as db:
        db.query(User).filter_by(username="jane@example.com").update({"is_active": False})
        db.commit()
    client.cookies.clear()
    state = start("login")
    denied = client.get(f"/api/auth/entra/callback?code=c4&state={state}", follow_redirects=False)
    assert "sso_error=inactive" in denied.headers["location"]

    with sessions() as db:
        db.merge(Setting(key="entra_enabled", value="false"))
        db.commit()
    assert client.get("/api/auth/entra/start", follow_redirects=False).status_code == 404
    assert client.get("/api/auth/providers").json()["entra"] is False


ENTRA_PROVIDER = "/api/auth-providers/entra"


@pytest.fixture
def active_entra(env, signing_key, monkeypatch):
    client, sessions = env
    enable(sessions, "entra_enabled")
    live = {"tenant_id": TENANT, "client_id": CLIENT, "redirect_uri": REDIRECT, "enabled": True,
            "role_mappings": [], "default_role": "viewer"}
    with sessions() as db:
        entra_auth.save_config(db, live, "live-secret")
        entra_auth.store_last_test(db, True, "Previous test", entra_auth.config_fingerprint(live, "live-secret"))
        db.add(User(username="operator", password_hash="unused", force_password_change=False, role="operator"))
        db.commit()
    client.cookies.set("lanlens_session", create_access_token("admin"))
    private_key, jwks = signing_key
    exchanged = {}

    async def metadata(_tenant):
        return METADATA

    async def keys(_uri, force=False):
        return jwks

    async def exchange(metadata, cfg, secret, code, verifier):
        exchanged["secret"] = secret
        return id_token(private_key, exchanged["nonce"])

    monkeypatch.setattr(entra_auth, "fetch_metadata", metadata)
    monkeypatch.setattr(entra_auth, "fetch_jwks", keys)
    monkeypatch.setattr(entra_auth, "exchange_code", exchange)

    def test_draft(draft_id, cancel=False):
        start = client.get("/api/auth/entra/start", params={"mode": "test", "draft_id": draft_id},
                           follow_redirects=False)
        assert start.status_code == 302, start.text
        query = parse_qs(urlparse(start.headers["location"]).query)
        exchanged["nonce"] = query["nonce"][0]
        params = {"error": "access_denied"} if cancel else {"code": "test-code"}
        params["state"] = query["state"][0]
        result = client.get("/api/auth/entra/callback", params=params, follow_redirects=False)
        outcome = "failed" if cancel else "ok"
        assert result.headers["location"] == f"https://lanlens.example.com/base/settings?entra_test={outcome}"
        return client.get(ENTRA_PROVIDER)

    return client, sessions, live, test_draft, exchanged


def test_entra_mapping_draft_preserves_live_sign_in_until_explicit_save(active_entra):
    client, sessions, live, test_draft, exchanged = active_entra
    proposed = {**live, "role_mappings": [{"group": ADMIN_GROUP, "role": "operator"}], "default_role": ""}
    assert client.put(ENTRA_PROVIDER, json=proposed).status_code == 409
    draft_id = client.post(ENTRA_PROVIDER + "/draft", json=proposed).json()["draft_id"]
    request = {**proposed, "draft_id": draft_id}
    assert client.put(ENTRA_PROVIDER, json=request).status_code == 409
    config = test_draft(draft_id).json()
    assert config["active"] and config["role_mappings"] == [] and config["default_role"] == "viewer"
    draft = config["draft"]
    assert draft["draft_id"] == draft_id and draft["role_mappings"] == proposed["role_mappings"]
    assert draft["last_test"]["ok"] and draft["last_test"]["current"]
    assert draft["last_test"]["mapped_role"] == "operator"
    assert exchanged["secret"] == "live-secret"
    with sessions() as db:
        assert db.query(User).filter_by(username="jane@example.com").first() is None

    for change in ({"default_role": "viewer"}, {"role_mappings": [{"group": ADMIN_GROUP, "role": "admin"}]}):
        assert client.put(ENTRA_PROVIDER, json={**request, **change}).status_code == 409
    saved = client.put(ENTRA_PROVIDER, json=request)
    assert saved.status_code == 200, saved.text
    assert saved.json()["active"] and saved.json()["role_mappings"] == proposed["role_mappings"]
    assert saved.json()["last_test"]["current"] and not saved.json().get("draft")


def test_entra_cancel_retry_secret_rotation_and_discard(active_entra):
    client, sessions, live, test_draft, exchanged = active_entra
    proposed = {**live, "default_role": "operator"}
    path = ENTRA_PROVIDER + "/draft"
    assert client.post(path, headers=as_user("operator"), json=proposed).status_code == 403
    created = client.post(path, json={**proposed, "client_secret": "pending-secret"})
    assert "pending-secret" not in created.text
    draft_id = created.json()["draft_id"]
    failed = test_draft(draft_id, cancel=True)
    assert "pending-secret" not in failed.text and failed.json()["draft"]["last_test"]["ok"] is False
    assert failed.json()["active"] and failed.json()["default_role"] == "viewer"
    assert client.put(ENTRA_PROVIDER, json={**proposed, "draft_id": draft_id}).status_code == 409
    with sessions() as db:
        assert entra_auth.load_client_secret(db) == "live-secret"

    retry = client.post(path, json={**proposed, "draft_id": draft_id}).json()["draft_id"]
    result = test_draft(retry)
    assert "pending-secret" not in result.text and result.json()["draft"]["client_secret_configured"]
    assert result.json()["draft"]["last_test"]["mapped_role"] == "operator"
    assert exchanged["secret"] == "pending-secret"
    saved = client.put(ENTRA_PROVIDER, json={**proposed, "draft_id": retry})
    assert saved.status_code == 200 and "pending-secret" not in saved.text
    with sessions() as db:
        assert entra_auth.load_client_secret(db) == "pending-secret"
        assert all("pending-secret" not in (row.details_json or "") for row in db.query(AuthAuditEvent))

    discard = client.post(path, json=live).json()["draft_id"]
    assert client.delete(f"{path}/{discard}", headers=as_user("operator")).status_code == 403
    assert client.delete(f"{path}/{discard}").status_code == 200
    assert client.put(ENTRA_PROVIDER, json={**live, "draft_id": discard}).status_code == 409
    current = client.get(ENTRA_PROVIDER).json()
    assert not current.get("draft") and current["active"] and current["default_role"] == "operator"


def test_entra_draft_is_bound_to_admin_and_invalid_after_replacement_or_expiry(active_entra, monkeypatch):
    client, sessions, live, _, _ = active_entra
    path = ENTRA_PROVIDER + "/draft"
    proposal = {**live, "default_role": "operator"}
    first = client.post(path, json=proposal).json()["draft_id"]
    # A draft can never be selected for a real login.
    assert client.get("/api/auth/entra/start", params={"draft_id": first}, follow_redirects=False).status_code == 400
    with sessions() as db:
        db.add(User(username="second", password_hash="unused", force_password_change=False, role="admin"))
        db.commit()
    assert not client.get(ENTRA_PROVIDER, headers=as_user("second")).json().get("draft")
    assert client.put(ENTRA_PROVIDER, headers=as_user("second"), json={**proposal, "draft_id": first}).status_code == 409

    start = client.get("/api/auth/entra/start", params={"mode": "test", "draft_id": first}, follow_redirects=False)
    state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
    second = client.post(path, json=proposal).json()["draft_id"]
    response = client.get("/api/auth/entra/callback", params={"code": "old", "state": state}, follow_redirects=False)
    assert response.headers["location"].endswith("/settings?entra_test=failed")
    draft = client.get(ENTRA_PROVIDER).json()["draft"]
    assert draft["draft_id"] == second and draft["last_test"]["ok"] is None
    with sessions() as db:
        entra_auth.save_config(db, {**live, "default_role": "admin"}, None)
        db.commit()
    assert not client.get(ENTRA_PROVIDER).json().get("draft")
    assert client.post(path, json={**proposal, "draft_id": second}).status_code == 409

    monkeypatch.setattr(entra_auth, "DRAFT_TTL_SECONDS", -1)
    expired = client.post(path, json=proposal).json()["draft_id"]
    assert client.put(ENTRA_PROVIDER, json={**proposal, "draft_id": expired}).status_code == 409
    assert not client.get(ENTRA_PROVIDER).json().get("draft")


def test_entra_initial_draft_allows_enabling_after_test(active_entra):
    client, _, live, test_draft, _ = active_entra
    off = {**live, "enabled": False}
    assert client.put(ENTRA_PROVIDER, json=off).status_code == 200
    updated = {**off, "default_role": "operator"}
    draft_id = client.post(ENTRA_PROVIDER + "/draft", json=updated).json()["draft_id"]
    result = test_draft(draft_id).json()
    assert not result["active"] and result["draft"]["last_test"]["ok"]
    assert client.put(ENTRA_PROVIDER, json={**updated, "draft_id": draft_id, "enabled": True}).json()["active"]
