"""Optional Microsoft Entra ID (OIDC) sign-in with group/app-role mapping (#166).

Authorization code flow with PKCE, a nonce and a signed, short-lived state
cookie. Only single-tenant authorities are accepted so issuer validation is
exact. ID tokens are verified against the tenant JWKS (RS256, audience =
client ID, issuer from tenant metadata, nonce).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Optional
from urllib.parse import urlencode, urlparse

import httpx
import jwt
from sqlalchemy.orm import Session

from ..config import settings
from ..models import Setting
from .access_control import FEATURE_ENTRA, ROLES, feature_enabled, highest_role
from .crypto import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

CONFIG_KEY = "entra_config"
SECRET_KEY = "entra_client_secret"
LAST_TEST_KEY = "entra_last_test"
CALLBACK_PATH = "/api/auth/entra/callback"
AUTHORITY_HOST = "https://login.microsoftonline.com"
STATE_COOKIE = "lanlens_oidc"
STATE_TTL_SECONDS = 600
DRAFT_TTL_SECONDS = 15 * 60
DRAFT_PREFIX = "entra_test_draft_"
METADATA_TTL_SECONDS = 3600
MULTI_TENANT_ALIASES = {"common", "organizations", "consumers"}
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "tenant_id": "",
    "client_id": "",
    "redirect_uri": "",
    "role_mappings": [],
    "default_role": "",
}
CONFIG_FIELDS = tuple(DEFAULT_CONFIG)

_metadata_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_jwks_cache: dict[str, tuple[float, dict[str, Any]]] = {}


class EntraError(Exception):
    """Sign-in failed; ``code`` is a short, non-sensitive reason for the UI."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


@dataclass
class EntraIdentity:
    external_id: str
    username: str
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


def load_client_secret(db: Session) -> str:
    encrypted = _setting(db, SECRET_KEY)
    if not encrypted:
        return ""
    try:
        return decrypt_secret(encrypted)
    except ValueError:
        logger.warning("Entra client secret cannot be decrypted; re-enter it")
        return ""


def client_secret_configured(db: Session) -> bool:
    return bool(_setting(db, SECRET_KEY))


def validate_redirect_uri(value: str) -> str:
    parsed = urlparse(value)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise ValueError("Redirect URI must use https:// (http:// only for localhost)")
    if not parsed.hostname or parsed.query or parsed.fragment:
        raise ValueError("Redirect URI must be an absolute URL without query or fragment")
    if not parsed.path.endswith(CALLBACK_PATH):
        raise ValueError(f"Redirect URI must end with {CALLBACK_PATH}")
    return value


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    from .ldap_auth import normalize_mappings

    clean = dict(DEFAULT_CONFIG)
    clean.update({key: config[key] for key in CONFIG_FIELDS if key in config})
    for key in ("tenant_id", "client_id", "redirect_uri", "default_role"):
        clean[key] = str(clean.get(key) or "").strip()
    clean["enabled"] = bool(clean.get("enabled"))
    clean["role_mappings"] = normalize_mappings(clean.get("role_mappings"))
    if clean["default_role"] and clean["default_role"] not in ROLES:
        raise ValueError("Default role must be empty or a known role")
    tenant = clean["tenant_id"]
    if tenant:
        if tenant.lower() in MULTI_TENANT_ALIASES:
            raise ValueError("Use your tenant ID or primary domain; multi-tenant authorities are not supported")
        if not (GUID_RE.match(tenant) or DOMAIN_RE.match(tenant)):
            raise ValueError("Tenant must be a directory (tenant) ID or a verified domain")
    if clean["client_id"] and not GUID_RE.match(clean["client_id"]):
        raise ValueError("Client ID must be the application (client) ID GUID")
    if clean["redirect_uri"]:
        validate_redirect_uri(clean["redirect_uri"])
    if clean["enabled"]:
        missing = [key for key in ("tenant_id", "client_id", "redirect_uri") if not clean[key]]
        if missing:
            raise ValueError(f"Missing required Entra ID settings: {', '.join(missing)}")
        if not clean["role_mappings"] and not clean["default_role"]:
            raise ValueError("Map at least one group or app role to a LanLens role, or choose a default role")
    return clean


def config_fingerprint(config: dict[str, Any], client_secret: str) -> str:
    material = {key: config.get(key) for key in CONFIG_FIELDS if key != "enabled"}
    payload = json.dumps(material, sort_keys=True) + "\0" + client_secret
    return hmac.new(settings.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def save_config(db: Session, config: dict[str, Any], client_secret: Optional[str]) -> None:
    _store(db, CONFIG_KEY, json.dumps({key: config[key] for key in CONFIG_FIELDS}))
    if client_secret is not None:
        _store(db, SECRET_KEY, encrypt_secret(client_secret) if client_secret else None)


def load_last_test(db: Session) -> dict[str, Any]:
    try:
        value = json.loads(_setting(db, LAST_TEST_KEY) or "{}")
    except ValueError:
        value = {}
    return value if isinstance(value, dict) else {}


def _live_revision(db: Session) -> str:
    config = load_config(db)
    return f"{int(config['enabled'])}:{config_fingerprint(config, load_client_secret(db))}"


def create_draft(db: Session, actor_id: int, config: dict, secret_input: Optional[str]) -> str:
    """One encrypted, time-limited proposal per admin. Never used for ordinary sign-ins."""
    db.query(Setting).filter(
        Setting.key.startswith(DRAFT_PREFIX, autoescape=True),
        Setting.updated_at < datetime.utcnow() - timedelta(seconds=DRAFT_TTL_SECONDS),
    ).delete(synchronize_session=False)
    draft = {
        "draft_id": secrets.token_urlsafe(24), "actor_id": actor_id, "live": _live_revision(db),
        "config": config, "secret_input": secret_input, "expires": time.time() + DRAFT_TTL_SECONDS,
    }
    _store(db, DRAFT_PREFIX + str(actor_id), encrypt_secret(json.dumps(draft)))
    return draft["draft_id"]


def load_draft(db: Session, actor_id: int, draft_id: Optional[str] = None) -> Optional[dict]:
    ciphertext = _setting(db, DRAFT_PREFIX + str(actor_id))
    if not ciphertext:
        return None
    try:
        draft = json.loads(decrypt_secret(ciphertext))
    except ValueError:
        return None
    if (draft["actor_id"] != actor_id or draft["expires"] <= time.time()
            or (draft_id is not None and draft["draft_id"] != draft_id)
            or draft["live"] != _live_revision(db)):
        return None
    # Compare against this snapshot before storing a callback from another tab.
    return {**draft, "_snapshot": ciphertext}


def discard_draft(db: Session, actor_id: int) -> None:
    db.query(Setting).filter(Setting.key == DRAFT_PREFIX + str(actor_id)).delete()


def store_last_test(db: Session, ok: bool, message: str, fingerprint: str,
                    tested_user: Optional[str] = None, mapped_role: Optional[str] = None,
                    *, draft: Optional[dict] = None) -> bool:
    result = {
        "ok": ok, "message": message, "tested_user": tested_user, "mapped_role": mapped_role,
        "tested_at": datetime.utcnow().isoformat() + "Z", "fingerprint": fingerprint,
    }
    if draft is None:
        _store(db, LAST_TEST_KEY, json.dumps(result))
        return True
    updated = {**draft, "last_test": result, "expires": time.time() + DRAFT_TTL_SECONDS}
    snapshot = updated.pop("_snapshot")
    changed = db.query(Setting).filter(
        Setting.key == DRAFT_PREFIX + str(draft["actor_id"]), Setting.value == snapshot,
    ).update({"value": encrypt_secret(json.dumps(updated))}, synchronize_session=False)
    return bool(changed)


def promote_draft_test(db: Session, draft: dict) -> None:
    _store(db, LAST_TEST_KEY, json.dumps(draft.get("last_test") or {}))


def entra_sign_in_active(db: Session) -> bool:
    return feature_enabled(db, FEATURE_ENTRA) and bool(load_config(db).get("enabled"))


def app_root_from_redirect(redirect_uri: str) -> str:
    """The LanLens base URL (handles reverse-proxy base paths)."""
    return redirect_uri[: -len(CALLBACK_PATH)] or "/"


# ── OIDC protocol ───────────────────────────────────────────────────────────

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def new_flow(mode: str, actor: Optional[str], fingerprint: str, draft_id: Optional[str] = None) -> tuple[dict[str, Any], str]:
    """Return (flow state, signed cookie value)."""
    flow = {
        "state": secrets.token_urlsafe(32),
        "nonce": secrets.token_urlsafe(32),
        "verifier": secrets.token_urlsafe(64),
        "mode": mode,
        "actor": actor,
        "fp": fingerprint,
        "exp": int(time.time()) + STATE_TTL_SECONDS,
        "typ": "entra_flow",
    }
    if draft_id is not None:
        flow["draft_id"] = draft_id
    return flow, jwt.encode(flow, settings.secret_key, algorithm="HS256")


def read_flow(cookie_value: Optional[str], state: Optional[str]) -> dict[str, Any]:
    if not cookie_value or not state:
        raise EntraError("state_missing")
    try:
        flow = jwt.decode(cookie_value, settings.secret_key, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise EntraError("state_expired")
    if flow.get("typ") != "entra_flow" or not hmac.compare_digest(str(flow.get("state")), state):
        raise EntraError("state_mismatch")
    return flow


def code_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode()).digest())


async def fetch_metadata(tenant_id: str) -> dict[str, Any]:
    cached = _metadata_cache.get(tenant_id)
    if cached and cached[0] > time.time():
        return cached[1]
    url = f"{AUTHORITY_HOST}/{tenant_id}/v2.0/.well-known/openid-configuration"
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(url)
            response.raise_for_status()
            metadata = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise EntraError("metadata_unavailable", f"Cannot load tenant metadata: {exc}") from exc
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
        if not metadata.get(key):
            raise EntraError("metadata_invalid", f"Tenant metadata lacks {key}")
    _metadata_cache[tenant_id] = (time.time() + METADATA_TTL_SECONDS, metadata)
    return metadata


async def fetch_jwks(jwks_uri: str, force: bool = False) -> dict[str, Any]:
    cached = _jwks_cache.get(jwks_uri)
    if cached and cached[0] > time.time() and not force:
        return cached[1]
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(jwks_uri)
            response.raise_for_status()
            jwks = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise EntraError("jwks_unavailable", f"Cannot load signing keys: {exc}") from exc
    _jwks_cache[jwks_uri] = (time.time() + METADATA_TTL_SECONDS, jwks)
    return jwks


def authorization_url(metadata: dict[str, Any], config: dict[str, Any], flow: dict[str, Any]) -> str:
    params = {
        "client_id": config["client_id"],
        "response_type": "code",
        "redirect_uri": config["redirect_uri"],
        "response_mode": "query",
        "scope": "openid profile email",
        "state": flow["state"],
        "nonce": flow["nonce"],
        "code_challenge": code_challenge(flow["verifier"]),
        "code_challenge_method": "S256",
    }
    if flow.get("mode") == "test":
        params["prompt"] = "select_account"
    return f"{metadata['authorization_endpoint']}?{urlencode(params)}"


async def exchange_code(metadata: dict[str, Any], config: dict[str, Any], client_secret: str,
                        code: str, verifier: str) -> str:
    data = {
        "client_id": config["client_id"],
        "client_secret": client_secret,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": config["redirect_uri"],
        "code_verifier": verifier,
        "scope": "openid profile email",
    }
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.post(metadata["token_endpoint"], data=data)
    except httpx.HTTPError as exc:
        raise EntraError("token_exchange_failed", f"Token endpoint unreachable: {exc}") from exc
    if response.status_code != 200:
        try:
            error = response.json().get("error", "error")
        except ValueError:
            error = "error"
        # Error codes (e.g. invalid_client) are safe to log; descriptions may echo input.
        raise EntraError("token_exchange_failed", f"Token endpoint rejected the code: {error}")
    id_token = (response.json() or {}).get("id_token")
    if not id_token:
        raise EntraError("token_exchange_failed", "No ID token returned")
    return id_token


async def validate_id_token(id_token: str, metadata: dict[str, Any], config: dict[str, Any], nonce: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as exc:
        raise EntraError("invalid_token", "Malformed ID token") from exc
    if header.get("alg") != "RS256":
        raise EntraError("invalid_token", "Unexpected token algorithm")
    kid = header.get("kid")
    key = None
    for force in (False, True):  # refresh once for key rotation
        jwks = await fetch_jwks(metadata["jwks_uri"], force=force)
        match = next((item for item in jwks.get("keys", []) if item.get("kid") == kid), None)
        if match:
            key = jwt.PyJWK(match, algorithm="RS256").key
            break
    if key is None:
        raise EntraError("invalid_token", "Unknown signing key")
    try:
        claims = jwt.decode(
            id_token, key, algorithms=["RS256"], audience=config["client_id"], issuer=metadata["issuer"],
            leeway=60, options={"require": ["exp", "iat", "aud", "iss", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise EntraError("invalid_token", f"ID token rejected: {exc.__class__.__name__}") from exc
    if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise EntraError("invalid_token", "Nonce mismatch")
    return claims


def identity_from_claims(claims: dict[str, Any], config: dict[str, Any]) -> EntraIdentity:
    oid, tid = claims.get("oid"), claims.get("tid")
    username = str(claims.get("preferred_username") or claims.get("email") or "").strip().lower()
    if not oid or not tid or not username:
        raise EntraError("claims_missing", "ID token lacks oid, tid or preferred_username")
    if len(username) > 64:
        raise EntraError("username_too_long", "The Entra username exceeds 64 characters")
    groups = [str(item) for item in (claims.get("groups") or [])]
    app_roles = [str(item) for item in (claims.get("roles") or [])]
    candidates = {value.lower() for value in groups + app_roles}
    matched = [mapping["role"] for mapping in config.get("role_mappings", [])
               if mapping["group"].lower() in candidates]
    role = highest_role(matched) or (config.get("default_role") or None)
    identity = EntraIdentity(
        external_id=f"{tid}:{oid}", username=username, display_name=claims.get("name"),
        email=claims.get("email") or (username if "@" in username else None),
        groups=groups + app_roles, role=role,
    )
    if role is None:
        # Too many groups: Entra omits the claim and sends an overage pointer.
        overage = "groups" in (claims.get("_claim_names") or {})
        raise EntraError("group_overage" if overage else "no_role",
                         "Group claim overage; use app roles or a default role" if overage
                         else "No LanLens role is mapped for this account")
    return identity
