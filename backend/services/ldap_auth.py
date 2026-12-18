"""Optional LDAP / Active Directory sign-in with group-to-role mapping (#166).

Flow: bind with the service account, find exactly one user entry, bind as
that entry with the supplied password, then map directory groups to a LanLens
role. Empty passwords are rejected up front because many directories treat a
simple bind without password as an anonymous (successful) bind.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import ssl
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from ..config import settings
from ..models import Setting
from .access_control import FEATURE_LDAP, ROLES, feature_enabled, highest_role
from .crypto import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

CONFIG_KEY = "ldap_config"
SECRET_KEY = "ldap_bind_password"
LAST_TEST_KEY = "ldap_last_test"
AD_IN_CHAIN_RULE = "1.2.840.113556.1.4.1941"

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "server_url": "",
    "start_tls": False,
    "verify_tls": True,
    "ca_certificate": "",
    "bind_dn": "",
    "user_base_dn": "",
    "user_filter": "(&(objectClass=person)(sAMAccountName={username}))",
    "display_name_attribute": "displayName",
    "email_attribute": "mail",
    "group_attribute": "memberOf",
    "nested_groups": False,
    "role_mappings": [],
    "default_role": "",
    "timeout_seconds": 10,
}
CONFIG_FIELDS = tuple(DEFAULT_CONFIG)


class LdapError(Exception):
    """Configuration or directory failure (never a wrong password)."""


class LdapRoleDenied(Exception):
    """Authenticated, but no LanLens role is mapped for this account."""


@dataclass
class LdapIdentity:
    username: str
    dn: str
    display_name: Optional[str]
    email: Optional[str]
    groups: list[str] = field(default_factory=list)
    role: Optional[str] = None


# ── Configuration ───────────────────────────────────────────────────────────

def _setting(db: Session, key: str) -> Optional[str]:
    row = db.get(Setting, key)
    return row.value if row else None


def _store(db: Session, key: str, value: Optional[str]) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value, updated_at=datetime.utcnow()))
    else:
        row.value = value
        row.updated_at = datetime.utcnow()


def load_config(db: Session) -> dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    try:
        stored = json.loads(_setting(db, CONFIG_KEY) or "{}")
    except ValueError:
        stored = {}
    if isinstance(stored, dict):
        config.update({key: stored[key] for key in CONFIG_FIELDS if key in stored})
    return config


def load_bind_password(db: Session) -> str:
    encrypted = _setting(db, SECRET_KEY)
    if not encrypted:
        return ""
    try:
        return decrypt_secret(encrypted)
    except ValueError:
        logger.warning("LDAP bind password cannot be decrypted; re-enter it")
        return ""


def bind_password_configured(db: Session) -> bool:
    return bool(_setting(db, SECRET_KEY))


def normalize_mappings(raw: Any) -> list[dict[str, str]]:
    mappings = []
    for item in raw or []:
        group = str((item or {}).get("group", "")).strip()
        role = str((item or {}).get("role", "")).strip()
        if not group:
            continue
        if role not in ROLES:
            raise ValueError(f"Unknown role '{role}' in group mapping")
        mappings.append({"group": group, "role": role})
    return mappings


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    clean = dict(DEFAULT_CONFIG)
    clean.update({key: config[key] for key in CONFIG_FIELDS if key in config})
    for key in ("server_url", "bind_dn", "user_base_dn", "user_filter", "display_name_attribute",
                "email_attribute", "group_attribute", "ca_certificate", "default_role"):
        clean[key] = str(clean.get(key) or "").strip()
    for key in ("enabled", "start_tls", "verify_tls", "nested_groups"):
        clean[key] = bool(clean.get(key))
    try:
        clean["timeout_seconds"] = int(clean.get("timeout_seconds") or 10)
    except (TypeError, ValueError):
        raise ValueError("Timeout must be a number of seconds")
    if not 1 <= clean["timeout_seconds"] <= 60:
        raise ValueError("Timeout must be between 1 and 60 seconds")
    clean["role_mappings"] = normalize_mappings(clean.get("role_mappings"))
    if clean["default_role"] and clean["default_role"] not in ROLES:
        raise ValueError("Default role must be empty or a known role")
    if clean["server_url"]:
        parsed = urlparse(clean["server_url"])
        if parsed.scheme not in {"ldap", "ldaps"} or not parsed.hostname:
            raise ValueError("Server URL must look like ldaps://dc.example.com or ldap://dc.example.com")
        if parsed.scheme == "ldaps" and clean["start_tls"]:
            raise ValueError("StartTLS cannot be combined with ldaps://")
    if clean["user_filter"] and "{username}" not in clean["user_filter"]:
        raise ValueError("User filter must contain the {username} placeholder")
    if clean["ca_certificate"] and "BEGIN CERTIFICATE" not in clean["ca_certificate"]:
        raise ValueError("CA certificate must be PEM encoded")
    if clean["enabled"]:
        missing = [key for key in ("server_url", "user_base_dn", "user_filter") if not clean[key]]
        if missing:
            raise ValueError(f"Missing required LDAP settings: {', '.join(missing)}")
        if not clean["role_mappings"] and not clean["default_role"]:
            raise ValueError("Map at least one group to a role or choose a default role")
    return clean


def config_fingerprint(config: dict[str, Any], bind_password: str) -> str:
    """Identifies the exact configuration a connection test covered."""
    material = {key: config.get(key) for key in CONFIG_FIELDS if key != "enabled"}
    payload = json.dumps(material, sort_keys=True) + "\0" + bind_password
    return hmac.new(settings.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def load_last_test(db: Session) -> dict[str, Any]:
    try:
        value = json.loads(_setting(db, LAST_TEST_KEY) or "{}")
    except ValueError:
        value = {}
    return value if isinstance(value, dict) else {}


def store_last_test(db: Session, result: dict[str, Any], fingerprint: str) -> None:
    payload = {
        "ok": bool(result.get("ok")),
        "message": result.get("message"),
        "mapped_role": result.get("mapped_role"),
        "tested_user": result.get("tested_user"),
        "tested_at": datetime.utcnow().isoformat() + "Z",
        "fingerprint": fingerprint,
    }
    _store(db, LAST_TEST_KEY, json.dumps(payload))


def save_config(db: Session, config: dict[str, Any], bind_password: Optional[str]) -> dict[str, Any]:
    """Persist validated config. ``bind_password`` None keeps the stored secret."""
    _store(db, CONFIG_KEY, json.dumps({key: config[key] for key in CONFIG_FIELDS}))
    if bind_password is not None:
        _store(db, SECRET_KEY, encrypt_secret(bind_password) if bind_password else None)
    return config


def ldap_sign_in_active(db: Session) -> bool:
    return feature_enabled(db, FEATURE_LDAP) and bool(load_config(db).get("enabled"))


# ── Directory access ────────────────────────────────────────────────────────

def _normalize_dn(value: str) -> str:
    return ",".join(part.strip() for part in str(value).split(",")).lower()


def map_groups_to_role(groups: list[str], config: dict[str, Any]) -> Optional[str]:
    member_of = {_normalize_dn(group) for group in groups}
    matched = [mapping["role"] for mapping in config.get("role_mappings", [])
               if _normalize_dn(mapping["group"]) in member_of]
    return highest_role(matched) or (config.get("default_role") or None)


def _first(value: Any) -> Optional[str]:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return str(value) if value not in (None, "") else None


def _connect(config: dict[str, Any], user: Optional[str], password: Optional[str]):
    import ldap3  # imported lazily so LanLens starts without LDAP in use

    parsed = urlparse(config["server_url"])
    tls = ldap3.Tls(
        validate=ssl.CERT_REQUIRED if config.get("verify_tls", True) else ssl.CERT_NONE,
        ca_certs_data=config.get("ca_certificate") or None,
    )
    server = ldap3.Server(
        parsed.hostname,
        port=parsed.port or (636 if parsed.scheme == "ldaps" else 389),
        use_ssl=parsed.scheme == "ldaps",
        tls=tls,
        get_info=ldap3.NONE,
        connect_timeout=config["timeout_seconds"],
    )
    conn = ldap3.Connection(
        server, user=user, password=password, authentication=ldap3.SIMPLE if user else ldap3.ANONYMOUS,
        receive_timeout=config["timeout_seconds"], raise_exceptions=False, read_only=True, auto_bind=False,
    )
    try:
        conn.open()
        if conn.closed:
            raise LdapError("Cannot reach LDAP server: connection failed")
        if config.get("start_tls") and not conn.start_tls():
            raise LdapError("StartTLS negotiation failed")
    except LdapError:
        conn.unbind()
        raise
    except Exception as exc:  # ldap3 raises socket/TLS errors as LDAPException subclasses
        conn.unbind()
        raise LdapError(f"Cannot reach LDAP server: {exc}") from exc
    return conn


def _service_connection(config: dict[str, Any], bind_password: str):
    conn = _connect(config, config.get("bind_dn") or None, bind_password or None)
    try:
        bound = conn.bind()
    except Exception as exc:
        conn.unbind()
        raise LdapError(f"Service bind failed: {exc}") from exc
    if not bound:
        description = (conn.result or {}).get("description", "invalid credentials")
        conn.unbind()
        raise LdapError(f"Service bind failed: {description}")
    return conn


def _find_user(conn, config: dict[str, Any], username: str) -> tuple[str, dict[str, Any]]:
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars

    search_filter = config["user_filter"].replace("{username}", escape_filter_chars(username))
    attributes = [attr for attr in (config["display_name_attribute"], config["email_attribute"],
                                    config["group_attribute"]) if attr]
    conn.search(config["user_base_dn"], search_filter, search_scope=SUBTREE, attributes=attributes, size_limit=2)
    entries = [item for item in (conn.response or []) if item.get("type") == "searchResEntry"]
    if len(entries) != 1:
        raise LookupError("user not found" if not entries else "user filter matched more than one entry")
    return entries[0]["dn"], entries[0].get("attributes") or {}


def _groups(conn, config: dict[str, Any], user_dn: str, attributes: dict[str, Any]) -> list[str]:
    raw = attributes.get(config["group_attribute"]) if config["group_attribute"] else None
    groups = [str(item) for item in (raw if isinstance(raw, (list, tuple)) else [raw] if raw else [])]
    if config.get("nested_groups"):
        from ldap3 import BASE
        from ldap3.utils.conv import escape_filter_chars

        known = {_normalize_dn(group) for group in groups}
        for mapping in config.get("role_mappings", []):
            if _normalize_dn(mapping["group"]) in known:
                continue
            nested_filter = f"(memberOf:{AD_IN_CHAIN_RULE}:={escape_filter_chars(mapping['group'])})"
            conn.search(user_dn, nested_filter, search_scope=BASE, attributes=[])
            if any(item.get("type") == "searchResEntry" for item in (conn.response or [])):
                groups.append(mapping["group"])
    return groups


def _verify_user_password(config: dict[str, Any], user_dn: str, password: str) -> bool:
    conn = _connect(config, user_dn, password)
    try:
        return bool(conn.bind())
    except Exception:
        return False
    finally:
        conn.unbind()


def authenticate(config: dict[str, Any], bind_password: str, username: str, password: str) -> Optional[LdapIdentity]:
    """Return the identity for valid credentials, None for invalid ones.

    Raises LdapError for configuration/connectivity problems and
    LdapRoleDenied when the account has no mapped role.
    """
    username = (username or "").strip()
    if not username or not password:
        return None
    conn = _service_connection(config, bind_password)
    try:
        try:
            user_dn, attributes = _find_user(conn, config, username)
        except LookupError:
            return None
        if not _verify_user_password(config, user_dn, password):
            return None
        groups = _groups(conn, config, user_dn, attributes)
    finally:
        conn.unbind()
    identity = LdapIdentity(
        username=username.lower(),
        dn=user_dn,
        display_name=_first(attributes.get(config["display_name_attribute"])),
        email=_first(attributes.get(config["email_attribute"])),
        groups=groups,
        role=map_groups_to_role(groups, config),
    )
    if identity.role is None:
        raise LdapRoleDenied(identity.username)
    return identity


def run_test(config: dict[str, Any], bind_password: str, username: str = "", password: str = "") -> dict[str, Any]:
    """Connection test (service bind) plus optional sign-in test."""
    steps: list[dict[str, Any]] = []
    if not config.get("server_url") or not config.get("user_base_dn"):
        return {"ok": False, "message": "Server URL and user base DN are required", "steps": steps}
    try:
        conn = _service_connection(config, bind_password)
    except LdapError as exc:
        steps.append({"step": "service_bind", "ok": False, "detail": str(exc)})
        return {"ok": False, "message": str(exc), "steps": steps}
    conn.unbind()
    steps.append({"step": "service_bind", "ok": True})
    if not username:
        return {"ok": True, "message": "Connection and service bind succeeded", "steps": steps}
    try:
        identity = authenticate(config, bind_password, username, password)
    except LdapRoleDenied:
        steps.append({"step": "sign_in", "ok": True})
        steps.append({"step": "role_mapping", "ok": False, "detail": "No group mapping or default role applies"})
        return {"ok": False, "message": "Signed in, but no LanLens role is mapped for this account",
                "steps": steps, "tested_user": username.strip().lower()}
    except LdapError as exc:
        steps.append({"step": "sign_in", "ok": False, "detail": str(exc)})
        return {"ok": False, "message": str(exc), "steps": steps}
    if identity is None:
        steps.append({"step": "sign_in", "ok": False, "detail": "Unknown user or wrong password"})
        return {"ok": False, "message": "Test sign-in failed: unknown user or wrong password", "steps": steps,
                "tested_user": username.strip().lower()}
    steps.append({"step": "sign_in", "ok": True})
    steps.append({"step": "role_mapping", "ok": True, "detail": identity.role})
    return {
        "ok": True,
        "message": f"Signed in as {identity.username}; mapped role: {identity.role}",
        "steps": steps,
        "tested_user": identity.username,
        "mapped_role": identity.role,
        "group_count": len(identity.groups),
    }
