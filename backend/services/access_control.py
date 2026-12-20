"""Roles, access feature flags and the authentication audit trail (#166).

Role policy is enforced centrally in ``get_current_user`` so every existing
router is covered without per-endpoint changes. Writes are default-deny for
viewers; operators may change inventory and run scans but not administer
LanLens; administrators may do everything.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Iterable, Optional

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from ..models import AuthAuditEvent, Setting, User
from .api_tokens import SCAN_ROUTES, request_route

logger = logging.getLogger(__name__)

ROLE_ADMIN = "admin"
ROLE_OPERATOR = "operator"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER)
ROLE_RANK = {ROLE_VIEWER: 1, ROLE_OPERATOR: 2, ROLE_ADMIN: 3}

AUTH_SOURCE_LOCAL = "local"
AUTH_SOURCE_LDAP = "ldap"
AUTH_SOURCE_ENTRA = "entra"
AUTH_SOURCES = (AUTH_SOURCE_LOCAL, AUTH_SOURCE_LDAP, AUTH_SOURCE_ENTRA)

# Placeholder hash for externally authenticated users. It is never a valid
# bcrypt hash, and local login refuses non-local users before verifying.
EXTERNAL_PASSWORD_HASH = "!external"

FEATURE_USER_MANAGEMENT = "user_management_enabled"
FEATURE_LDAP = "ldap_enabled"
FEATURE_ENTRA = "entra_enabled"
ACCESS_FEATURES = (FEATURE_USER_MANAGEMENT, FEATURE_LDAP, FEATURE_ENTRA)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Administration only, for every method (secrets, users, raw database).
ADMIN_ONLY_PREFIXES = (
    "/api/admin", "/api/users", "/api/auth-providers", "/api/credentials",
    "/api/debug", "/api/api-tokens", "/api/backups",
)
# Readable by everyone, but configuration changes are administrative.
ADMIN_WRITE_PREFIXES = (
    "/api/settings", "/api/idoit", "/api/cmdb", "/api/vsphere", "/api/scan-nodes",
    "/api/agents", "/api/plugins", "/api/auto-scan-rules", "/api/snmp/profiles",
    "/api/certificates/config", "/api/device-types/config", "/api/traffic", "/api/ai-analysis",
)
# Personal, harmless writes every signed-in role needs for the UI to work.
ALL_ROLE_WRITE_ROUTES = {
    ("POST", "/api/auth/logout"),
    ("POST", "/api/auth/change-password"),
    ("POST", "/api/client-errors"),
    ("POST", "/api/devices/{device_id}/mark-viewed"),
    ("POST", "/api/devices/bulk-mark-viewed"),
    ("PUT", "/api/notifications/read-all"),
}
OPERATOR_SCAN_ROUTES = {("POST", path) for path in SCAN_ROUTES}


def _matches(path: str, prefixes: Iterable[str]) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes)


def role_allows(role: str, method: str, path: str) -> bool:
    """Pure policy check; ``path`` is the registered route template."""
    method = method.upper()
    if role == ROLE_ADMIN:
        return True
    if _matches(path, ADMIN_ONLY_PREFIXES):
        return False
    if method in SAFE_METHODS or (method, path) in ALL_ROLE_WRITE_ROUTES:
        return True
    if role == ROLE_OPERATOR:
        if (method, path) in OPERATOR_SCAN_ROUTES:
            return True
        return not _matches(path, ADMIN_WRITE_PREFIXES)
    return False


def enforce_role(request: Request, user: User) -> None:
    role = user.role if user.role in ROLES else ROLE_VIEWER
    if role == ROLE_ADMIN:
        return
    if not role_allows(role, request.method, request_route(request)):
        raise HTTPException(403, "Your LanLens role does not permit this action")


def is_admin(user: Optional[User]) -> bool:
    return bool(user and user.role == ROLE_ADMIN)


def highest_role(roles: Iterable[str]) -> Optional[str]:
    valid = [role for role in roles if role in ROLE_RANK]
    return max(valid, key=ROLE_RANK.__getitem__) if valid else None


# ── Feature flags ───────────────────────────────────────────────────────────

def feature_enabled(db: Session, key: str) -> bool:
    row = db.get(Setting, key)
    return bool(row and row.value == "true")


def set_feature(db: Session, key: str, enabled: bool) -> bool:
    """Persist a flag; returns True when the value changed."""
    row = db.get(Setting, key)
    value = "true" if enabled else "false"
    if row is None:
        db.add(Setting(key=key, value=value, updated_at=datetime.utcnow()))
        return enabled
    if row.value == value:
        return False
    row.value = value
    row.updated_at = datetime.utcnow()
    return True


def require_feature(db: Session, key: str) -> None:
    # 404 instead of 403: disabled integrations must not expose their routes.
    if not feature_enabled(db, key):
        raise HTTPException(404, "Not found")


def auth_source_available(db: Session, auth_source: str) -> bool:
    """External accounts can only authenticate while their provider is active."""
    if auth_source == AUTH_SOURCE_LDAP:
        from .ldap_auth import ldap_sign_in_active
        return ldap_sign_in_active(db)
    if auth_source == AUTH_SOURCE_ENTRA:
        from .entra_auth import entra_sign_in_active
        return entra_sign_in_active(db)
    return auth_source == AUTH_SOURCE_LOCAL


def active_local_admin_count(db: Session, exclude_user_id: Optional[int] = None) -> int:
    query = db.query(User).filter(
        User.role == ROLE_ADMIN, User.is_active.is_(True), User.auth_source == AUTH_SOURCE_LOCAL,
    )
    if exclude_user_id is not None:
        query = query.filter(User.id != exclude_user_id)
    return query.count()


# ── Audit ───────────────────────────────────────────────────────────────────

_SECRET_HINTS = ("password", "secret", "token", "credential", "key")


def sanitize_details(details: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Drop anything that looks like a secret value; keep a change marker."""
    if not details:
        return None
    clean: dict[str, Any] = {}
    for key, value in details.items():
        lowered = key.lower()
        if any(hint in lowered for hint in _SECRET_HINTS) and not lowered.endswith(("_changed", "_configured")):
            clean[f"{key}_changed"] = bool(value)
            continue
        if isinstance(value, dict):
            clean[key] = sanitize_details(value)
        else:
            clean[key] = value
    return clean


def client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None:
        return None
    forwarded = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    return (forwarded or (request.client.host if request.client else None) or None)


def audit(
    db: Session,
    action: str,
    *,
    actor: Optional[User] = None,
    target_type: Optional[str] = None,
    target: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
    request: Optional[Request] = None,
) -> AuthAuditEvent:
    """Add an audit event to the session; the caller commits with its change."""
    clean = sanitize_details(details)
    event = AuthAuditEvent(
        created_at=datetime.utcnow(),
        actor_user_id=actor.id if actor else None,
        actor_username=actor.username if actor else None,
        action=action,
        target_type=target_type,
        target=target,
        details_json=json.dumps(clean, sort_keys=True) if clean else None,
        ip_address=client_ip(request),
    )
    db.add(event)
    logger.info("audit %s target=%s:%s actor=%s", action, target_type, target, actor.username if actor else None)
    return event


def changed_fields(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    return sorted(key for key in set(before) | set(after) if before.get(key) != after.get(key))
