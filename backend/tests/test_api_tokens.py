"""Exercise real scoped-token authentication, issuance and revocation over HTTP."""
import json
import os
from datetime import datetime, timedelta

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-api-tokens-123456789")

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.auth.jwt_handler import create_access_token
from backend.config import settings
from backend.database import Base, get_db
from backend.models import RestApiToken, Setting, User
from backend.routers import api_tokens
from backend.services.api_tokens import ROUTE_SCOPES, rest_api_enabled, token_digest


@pytest.fixture
def token_api(monkeypatch):
    monkeypatch.setattr(settings, "api_token", "")
    monkeypatch.setattr(settings, "api_token_read_only", True)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    with sessions() as db:
        db.add_all([User(id=1, username="admin", password_hash="unused", force_password_change=False),
                    User(id=2, username="second", password_hash="unused", force_password_change=False),
                    Setting(key="rest_api_enabled", value="true")])
        db.commit()
    app = FastAPI()
    app.include_router(api_tokens.router)
    app.include_router(api_tokens.integration_router)
    calls = []

    def database():
        with sessions() as db:
            yield db
    app.dependency_overrides[get_db] = database

    @app.get("/api/devices")
    def inventory(search: str = "", _: User = Depends(get_current_user)) -> dict:
        return {"devices": [{"id": 7, "label": "Example host"}], "search": search}

    @app.get("/api/devices/{device_id}")
    def device(device_id: int, _: User = Depends(get_current_user)) -> dict:
        return {"id": device_id}

    @app.get("/api/dns-names/devices/{device_id}")
    def dns_names(device_id: int, refresh: bool = False, _: User = Depends(get_current_user)) -> list:
        if refresh:
            calls.append("dns-refresh")
        return []

    @app.post("/api/scan/start")
    def scan(_: User = Depends(get_current_user)) -> dict:
        calls.append("scan")
        return {"message": "Scan started", "success": True}

    def forbidden(_: User = Depends(get_current_user)):
        calls.append("administration")
        return {"message": "User-only operation"}

    for path in ("/api/settings", "/api/credentials", "/api/backups/export", "/api/admin/users", "/api/debug/logs"):
        app.add_api_route(path, forbidden, methods=["GET", "POST"])
    app.add_api_route("/api/devices/{device_id}/deep-scan/agent-update", forbidden, methods=["POST"])
    client = TestClient(app)
    yield client, sessions, calls
    client.close()
    engine.dispose()


def session_headers(username="admin"):
    return {"Authorization": "Bearer " + create_access_token(username)}


def issue(client, **body):
    response = client.post("/api/api-tokens", headers=session_headers(), json={"name": "n8n inventory", **body})
    assert response.status_code == 201, response.text
    return response.json()


def bearer(token):
    return {"Authorization": "Bearer " + token}


def set_feature(sessions, enabled):
    with sessions() as db:
        db.query(Setting).filter_by(key="rest_api_enabled").one().value = "true" if enabled else "false"
        db.commit()


def test_token_is_returned_once_only_hash_is_stored_and_use_is_recorded(token_api):
    client, sessions, _ = token_api
    created = issue(client)
    assert created["scopes"] == ["inventory:read"]
    assert created["expires_at"].endswith("Z")
    raw = created["token"]
    with sessions() as db:
        row = db.get(RestApiToken, created["id"])
        assert row.token_hash == token_digest(raw)
        assert row.token_prefix in raw and row.token_prefix != raw
        assert row.last_used_at is None
        assert raw not in json.dumps({column.name: str(getattr(row, column.name)) for column in row.__table__.columns})
    response = client.get("/api/devices?search=host", headers=bearer(raw))
    assert response.status_code == 200 and response.json()["search"] == "host"
    listing = client.get("/api/api-tokens", headers=session_headers())
    assert listing.status_code == 200
    assert listing.headers["cache-control"] == "no-store"
    assert raw not in listing.text and "token_hash" not in listing.text
    assert listing.json()["tokens"][0]["last_used_at"].endswith("Z")


def test_read_scope_cannot_scan_or_manage_tokens(token_api):
    client, _, calls = token_api
    token = issue(client)["token"]
    assert client.post("/api/scan/start", headers=bearer(token)).status_code == 403
    assert client.get("/api/api-tokens", headers=bearer(token)).status_code == 403
    assert client.post("/api/api-tokens", headers=bearer(token), json={"name": "escalation"}).status_code == 403
    assert calls == []


def test_scan_scope_only_allows_explicit_scan_operations(token_api):
    client, _, calls = token_api
    token = issue(client, scopes=["inventory:read", "scans:trigger"])["token"]
    assert client.post("/api/scan/start", headers=bearer(token)).status_code == 200
    for path in ("/api/settings", "/api/credentials", "/api/backups/export", "/api/admin/users", "/api/debug/logs"):
        for method in (client.get, client.post):
            assert method(path, headers=bearer(token)).status_code == 403
    assert client.post("/api/devices/7/deep-scan/agent-update", headers=bearer(token)).status_code == 403
    assert calls == ["scan"]


def test_capabilities_derive_parameters_and_schemas_from_actual_routes(token_api):
    client, _, _ = token_api
    token = issue(client, scopes=["scans:trigger"])["token"]
    assert client.get("/api/devices", headers=bearer(token)).status_code == 403
    response = client.get("/api/integrations/capabilities", headers=bearer(token))
    assert response.status_code == 200, response.text
    result = response.json()
    endpoints = {(entry["method"], entry["path"]): entry for entry in result["endpoints"]}
    assert endpoints[("POST", "/api/scan/start")]["permitted"]
    assert not endpoints[("GET", "/api/devices")]["permitted"]
    assert endpoints[("GET", "/api/devices")]["parameters"][0]["name"] == "search"
    assert "200" in endpoints[("GET", "/api/devices")]["responses"]
    assert not any("api-tokens" in path or "/api/settings" == path for _, path in endpoints)
    assert token not in response.text


def test_feature_off_blocks_tokens_immediately_and_cookie_can_manage_them(token_api):
    client, sessions, _ = token_api
    created = issue(client)
    set_feature(sessions, False)
    assert client.get("/api/devices", headers=bearer(created["token"])).status_code == 403
    client.cookies.set("lanlens_session", create_access_token("admin"))
    assert client.get("/api/devices").status_code == 200
    assert client.get("/api/api-tokens").json()["enabled"] is False
    assert client.post("/api/api-tokens", json={"name": "disabled"}).status_code == 403
    assert client.delete(f"/api/api-tokens/{created['id']}").status_code == 200
    set_feature(sessions, True)
    # Revocation still wins after access is enabled again; there is no fallback
    # to the browser cookie when a supplied Bearer credential is rejected.
    assert client.get("/api/devices", headers=bearer(created["token"])).status_code == 401


def test_expiry_revocation_and_token_ownership_are_enforced(token_api):
    client, sessions, _ = token_api
    created = issue(client, expires_in_days=None)
    assert created["expires_at"] is None
    assert client.get("/api/api-tokens", headers=session_headers("second")).json()["tokens"] == []
    path = f"/api/api-tokens/{created['id']}"
    assert client.delete(path, headers=session_headers("second")).status_code == 404
    with sessions() as db:
        db.get(RestApiToken, created["id"]).expires_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    assert client.get("/api/devices", headers=bearer(created["token"])).status_code == 401
    first = client.delete(path, headers=session_headers())
    second = client.delete(path, headers=session_headers())
    assert first.status_code == second.status_code == 200
    assert first.json()["revoked_at"] == second.json()["revoked_at"]
    assert "token" not in first.json()


def test_legacy_token_compatibility_and_explicit_disable(token_api, monkeypatch):
    client, sessions, calls = token_api
    legacy = "legacy-test-integration-credential-1234567890"
    monkeypatch.setattr(settings, "api_token", legacy)
    with sessions() as db:
        db.query(Setting).filter_by(key="rest_api_enabled").delete()
        db.commit()
        assert rest_api_enabled(db)
    assert client.get("/api/devices", headers=bearer(legacy)).status_code == 200
    assert client.post("/api/scan/start", headers=bearer(legacy)).status_code == 403
    monkeypatch.setattr(settings, "api_token_read_only", False)
    assert client.post("/api/scan/start", headers=bearer(legacy)).status_code == 200
    assert client.get("/api/api-tokens", headers=bearer(legacy)).status_code == 403
    assert client.post("/api/api-tokens", headers=bearer(legacy), json={"name": "denied"}).status_code == 403
    with sessions() as db:
        db.add(Setting(key="rest_api_enabled", value="false"))
        db.commit()
    assert client.get("/api/devices", headers=bearer(legacy)).status_code == 403
    assert client.get("/api/devices", headers=session_headers()).status_code == 200
    assert calls == ["scan"]


@pytest.mark.parametrize("body", [
    {"name": "   "}, {"name": "bad\nname"}, {"scopes": ["admin:write"]},
    {"scopes": []}, {"expires_in_days": 0}, {"expires_in_days": True},
    {"expires_in_days": 3651}, {"token": "caller-chosen-secret"},
])
def test_invalid_issuance_input_is_rejected_without_writing(token_api, body):
    client, sessions, _ = token_api
    response = client.post("/api/api-tokens", headers=session_headers(), json={"name": "test", **body})
    assert response.status_code == 422, response.text
    with sessions() as db:
        assert db.query(RestApiToken).count() == 0


def test_query_string_credentials_do_not_authenticate_and_path_matching_is_exact(token_api):
    client, _, _ = token_api
    token = issue(client)["token"]
    assert client.get("/api/devices", params={"token": token}).status_code == 401
    assert client.get("/api/devices/7", headers=bearer(token)).status_code == 200
    assert ("GET", "/api/devices/{device_id}") in ROUTE_SCOPES
    assert ("POST", "/api/devices/{device_id}") not in ROUTE_SCOPES
    assert ("GET", "/api/settings") not in ROUTE_SCOPES
    assert ("POST", "/api/inventory/applications/refresh-catalog") not in ROUTE_SCOPES


def test_missing_feature_setting_defaults_off_without_legacy_credentials(token_api):
    client, sessions, _ = token_api
    with sessions() as db:
        db.query(Setting).filter_by(key="rest_api_enabled").delete()
        db.commit()
        assert not rest_api_enabled(db)
    assert client.get("/api/api-tokens", headers=session_headers()).json()["enabled"] is False


def test_invalid_or_deleted_owner_credentials_fail_closed(token_api):
    client, sessions, _ = token_api
    created = issue(client)
    assert client.get("/api/devices", headers=bearer(created["token"] + "x")).status_code == 401
    with sessions() as db:
        db.get(RestApiToken, created["id"]).user_id = 99999
        db.commit()
    assert client.get("/api/devices", headers=bearer(created["token"])).status_code == 401


@pytest.mark.parametrize("refresh", ["true", "1", "on", "yes", "TRUE"])
def test_read_only_dns_lookup_cannot_trigger_refresh(token_api, refresh):
    client, _, calls = token_api
    read = issue(client)["token"]
    path = "/api/dns-names/devices/7"
    assert client.get(path, headers=bearer(read)).status_code == 200
    assert client.get(path + "?refresh=false", headers=bearer(read)).status_code == 200
    assert client.get(path, params={"refresh": refresh}, headers=bearer(read)).status_code == 403
    assert calls == []
    scan = issue(client, scopes=["inventory:read", "scans:trigger"])["token"]
    assert client.get(path, params={"refresh": refresh}, headers=bearer(scan)).status_code == 200
    assert calls == ["dns-refresh"]
