"""Scoped integration credentials and the explicit public integration contract."""
import hashlib
import json
import re
from datetime import datetime

from fastapi import HTTPException, Request
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..config import settings
from ..models import RestApiToken, Setting, User

TOKEN_PREFIX = "llapi_"
SCOPES = ("inventory:read", "scans:trigger")

# Exact registered route templates, never a prefix permission. New application
# routes are private until deliberately added to this contract.
READ_ROUTES = (
    "/api/health", "/api/integrations/capabilities",
    "/api/devices", "/api/devices/new", "/api/devices/{device_id}",
    "/api/devices/{device_id}/ports", "/api/devices/{device_id}/ip-history",
    "/api/devices/{device_id}/ping-history", "/api/devices/{device_id}/passive-discovery",
    "/api/devices/{device_id}/timeline", "/api/devices/bulk-port-scan/status",
    "/api/devices/{device_id}/manual-connect", "/api/dns-names/devices/{device_id}",
    "/api/dhcp-monitor/observations", "/api/dhcp-monitor/authorized-servers", "/api/dhcp-monitor/status",
    "/api/devices/{device_id}/deep-scan/runs",
    "/api/devices/{device_id}/deep-scan/runs/{run_id}",
    "/api/devices/{device_id}/deep-scan/findings",
    "/api/devices/{device_id}/deep-scan/agent-status",
    "/api/devices/{device_id}/deep-scan/relationships",
    "/api/services", "/api/services/groups",
    "/api/devices/{device_id}/services", "/api/devices/{device_id}/services/{service_id}",
    "/api/segments", "/api/inventory/applications", "/api/inventory/patches", "/api/inventory/topology",
    "/api/ai-analysis", "/api/ai-analysis/{analysis_id}",
    "/api/traffic/relations", "/api/traffic/map", "/api/traffic/timeline", "/api/traffic/status",
    "/api/device-types", "/api/device-types/reviews", "/api/device-types/{device_id}",
    "/api/certificates", "/api/certificates/cbom", "/api/certificates/cbom/coverage", "/api/certificates/cbom/export",
    "/api/inventory/changes", "/api/inventory/changes/export",
    "/api/inventory/report", "/api/inventory/export", "/api/ignore-rules", "/api/cmdb/devices",
    "/api/agents/overview", "/api/auto-scan-rules", "/api/auto-scan-rules/{rule_id}", "/api/deep-scan/overview",
    "/api/devices/{device_id}/deep-scan/config", "/api/scan-nodes", "/api/plugins",
    "/api/idoit/export/preview", "/api/idoit/logs", "/api/cmdb/logs", "/api/snmp/custom-queries",
    "/api/dashboards", "/api/dashboards/fields", "/api/dashboards/queries",
    "/api/dashboards/{dashboard_id}", "/api/dashboards/{dashboard_id}/preview",
    "/api/vsphere/inventory", "/api/vsphere/discover/status",
    "/api/snmp/switches", "/api/snmp/switches/{switch_id}/interfaces",
    "/api/snmp/devices/{device_id}/ports", "/api/snmp/devices/{device_id}/identity",
    "/api/snmp/topology/endpoints", "/api/snmp/custom-results",
    "/api/scan/status", "/api/scan/history",
    "/api/passive-discovery/observations", "/api/passive-discovery/ha-groups",
    "/api/passive-discovery/status", "/api/notifications", "/api/notifications/unread-count",
)
SCAN_ROUTES = (
    "/api/scan/start", "/api/devices/bulk-port-scan", "/api/devices/bulk-port-scan/cancel",
    "/api/devices/{device_id}/scan-ports", "/api/devices/{device_id}/scan-port-range",
    "/api/devices/{device_id}/scan-single-port", "/api/devices/{device_id}/refresh-status",
    "/api/devices/{device_id}/deep-scan/run",
    "/api/devices/{device_id}/services/{service_id}/check-tls",
    "/api/vsphere/discover", "/api/vsphere/discover/start",
    "/api/snmp/switches/{switch_id}/poll",
    "/api/snmp/switches/{switch_id}/custom-queries/poll",
    "/api/passive-discovery/capture",
    "/api/dhcp-monitor/capture", "/api/dhcp-monitor/sniff-requests", "/api/dns-names/sync",
)
ROUTE_SCOPES = {
    **{("GET", path): "inventory:read" for path in READ_ROUTES},
    **{("POST", path): "scans:trigger" for path in SCAN_ROUTES},
}


def rest_api_enabled(db: Session) -> bool:
    row = db.query(Setting).filter(Setting.key == "rest_api_enabled").first()
    # Existing environment-token deployments keep working until an operator
    # explicitly changes the switch. New installations are opt-in.
    return row.value == "true" if row is not None else bool(settings.api_token)


def require_rest_api_enabled(db: Session) -> None:
    if not rest_api_enabled(db):
        raise HTTPException(403, "External REST API access is disabled")


def token_digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def token_scopes(token: RestApiToken) -> list[str]:
    try:
        value = json.loads(token.scopes_json)
    except (ValueError, TypeError):
        return []
    if not isinstance(value, list) or any(scope not in SCOPES for scope in value):
        return []
    return sorted(set(value))


def request_route(request: Request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", request.url.path)


def required_scope(method: str, path: str) -> str | None:
    return ROUTE_SCOPES.get(("GET" if method.upper() == "HEAD" else method.upper(), path))


def authenticate_managed_token(raw: str, request: Request, db: Session) -> User:
    require_rest_api_enabled(db)
    if not re.fullmatch(r"llapi_[a-f0-9]{16}_[A-Za-z0-9_-]{43}", raw):
        raise HTTPException(401, "Invalid or expired API token", headers={"WWW-Authenticate": "Bearer"})
    token = db.query(RestApiToken).filter(RestApiToken.token_hash == token_digest(raw)).first()
    now = datetime.utcnow()
    if token is None or token.revoked_at is not None or (token.expires_at is not None and token.expires_at <= now):
        raise HTTPException(401, "Invalid or expired API token", headers={"WWW-Authenticate": "Bearer"})
    scopes = token_scopes(token)
    scope = required_scope(request.method, request_route(request))
    # Discovery is available even for a scan-only token so it can discover its
    # supported operations. All inventory endpoints still require read scope.
    discovery = request.method == "GET" and request_route(request) == "/api/integrations/capabilities"
    if not discovery and (scope is None or scope not in scopes):
        raise HTTPException(403, "API token does not permit this operation")
    if request_route(request) == "/api/dns-names/devices/{device_id}":
        # This legacy GET can trigger a real DNS probe. Read-only credentials
        # may retrieve stored names but must not use that refresh side effect.
        refresh = request.query_params.get("refresh")
        if refresh is not None and refresh.lower() not in {"false", "0", "off", "no"} and "scans:trigger" not in scopes:
            raise HTTPException(403, "DNS refresh requires scans:trigger scope")
    user = db.get(User, token.user_id)
    if user is None:
        raise HTTPException(401, "API token owner no longer exists")
    # Conditional update closes the read/revoke race; a revoked or expired
    # credential must not become usable merely through an old ORM snapshot.
    changed = db.query(RestApiToken).filter(
        RestApiToken.id == token.id, RestApiToken.revoked_at.is_(None),
        or_(RestApiToken.expires_at.is_(None), RestApiToken.expires_at > now),
    ).update({RestApiToken.last_used_at: now}, synchronize_session=False)
    if changed != 1:
        db.rollback()
        raise HTTPException(401, "Invalid or expired API token")
    db.commit()
    request.state.auth_kind = "managed_api_token"
    request.state.api_scopes = scopes
    request.state.api_token_id = token.id
    return user


def route_features(path: str) -> list[str]:
    if path.startswith("/api/vsphere/"):
        return ["advanced_view_enabled"] + (["show_vsphere"] if path in {"/api/vsphere/discover", "/api/vsphere/discover/start"} else [])
    if path.startswith("/api/dhcp-monitor/"):
        return ["advanced_view_enabled", "show_dhcp_monitor_nav"]
    if path in {"/api/cmdb/devices", "/api/cmdb/logs"} or path.startswith("/api/idoit/"):
        return ["advanced_view_enabled", "show_cmdb_integrations"]
    if path.startswith("/api/dns-names/"):
        return ["dns_names_enabled"] + (["axfr_dns_enabled"] if path.endswith("/sync") else [])
    if path.startswith("/api/snmp/") or path == "/api/scan-nodes":
        return ["advanced_view_enabled"]
    if path.startswith("/api/dashboards"):
        return ["advanced_view_enabled", "show_custom_dashboards"]
    if path == "/api/inventory/applications":
        return ["advanced_view_enabled", "show_applications_nav"]
    if path == "/api/inventory/patches":
        return ["advanced_view_enabled", "show_patches_nav"]
    if path.startswith("/api/ai-analysis"):
        return ["advanced_view_enabled", "show_ai_analysis_nav"]
    if path.startswith("/api/traffic"):
        return ["advanced_view_enabled", "show_traffic_nav"]
    if path.startswith("/api/device-types"):
        return ["advanced_view_enabled", "show_device_type_estimates"]
    if path.startswith("/api/certificates"):
        return ["advanced_view_enabled", "show_certificates_nav"]
    if path == "/api/plugins":
        return ["advanced_view_enabled", "show_plugin_api"]
    if path.startswith("/api/passive-discovery/") or path.endswith("/passive-discovery"):
        return ["advanced_view_enabled", "show_plugin_api", "show_passive_discovery"]
    if "/services" in path:
        return ["advanced_view_enabled", "show_services_nav"] + (["show_tls_checks"] if path.endswith("/check-tls") else [])
    if path.endswith("/ping-history"):
        return ["advanced_view_enabled", "show_ping_history"]
    return []


def capabilities(request: Request, db: Session) -> dict:
    """Use the real OpenAPI operations so parameters and schemas cannot drift."""
    document = request.app.openapi()
    kind = getattr(request.state, "auth_kind", "session")
    scopes = getattr(request.state, "api_scopes", list(SCOPES))
    endpoints = []
    schema_refs = set()

    def collect_refs(value):
        if isinstance(value, dict):
            reference = value.get("$ref")
            if isinstance(reference, str) and reference.startswith("#/components/schemas/"):
                schema_refs.add(reference.rsplit("/", 1)[-1])
            for item in value.values():
                collect_refs(item)
        elif isinstance(value, list):
            for item in value:
                collect_refs(item)

    for (method, path), scope in ROUTE_SCOPES.items():
        operation = document.get("paths", {}).get(path, {}).get(method.lower())
        if operation is None:
            continue
        public = path == "/api/health"
        discovery = path == "/api/integrations/capabilities"
        entry = {
            "method": method, "path": path, "required_scope": None if public or discovery else scope,
            "authentication_required": not public,
            "permitted": public or discovery or scope in scopes,
            "features": route_features(path), "summary": operation.get("summary", ""),
            "parameters": operation.get("parameters", []),
            "request_body": operation.get("requestBody"), "responses": operation.get("responses", {}),
        }
        if path == "/api/dns-names/devices/{device_id}":
            entry["conditional_scopes"] = [{"query_parameter": "refresh", "value": True, "required_scope": "scans:trigger"}]
        collect_refs(entry)
        endpoints.append(entry)
    schemas = document.get("components", {}).get("schemas", {})
    included = {}
    while schema_refs - included.keys():
        name = next(iter(schema_refs - included.keys()))
        included[name] = schemas.get(name, {})
        collect_refs(included[name])
    return {
        "enabled": rest_api_enabled(db), "authentication": kind, "scopes": scopes,
        "openapi_url": "/api/openapi.json", "docs_url": "/api/docs",
        "endpoints": endpoints, "schemas": included,
    }
