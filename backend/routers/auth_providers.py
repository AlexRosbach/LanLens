"""LDAP and Microsoft Entra ID configuration plus the access audit log (#166).

Administrator-only via the central role policy. Each provider's routes are
hidden (404) while its feature flag is off. Secrets are write-only: responses
only report whether one is configured.
"""
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..auth.dependencies import get_session_user
from ..database import get_db
from ..models import AuthAuditEvent, User
from ..schemas import (
    AuthAuditEventResponse,
    EntraConfigResponse,
    EntraConfigUpdate,
    EntraTestDraft,
    LdapConfigResponse,
    LdapConfigUpdate,
    LdapTestRequest,
    LdapTestResponse,
)
from ..services import entra_auth, ldap_auth
from ..services.access_control import (
    ACCESS_FEATURES,
    FEATURE_ENTRA,
    FEATURE_LDAP,
    audit,
    changed_fields,
    feature_enabled,
    require_feature,
)

router = APIRouter(prefix="/api/auth-providers", tags=["auth-providers"])

TEST_REQUIRED = "Run a successful test of exactly this configuration before enabling sign-in"


def _ldap_gate(db: Session = Depends(get_db)) -> None:
    require_feature(db, FEATURE_LDAP)


def _entra_gate(db: Session = Depends(get_db)) -> None:
    require_feature(db, FEATURE_ENTRA)


def _any_access_feature(db: Session = Depends(get_db)) -> None:
    if not any(feature_enabled(db, key) for key in ACCESS_FEATURES):
        raise HTTPException(404, "Not found")


def _secret_input(value) -> str | None:
    """None keeps the stored secret, "" clears it, anything else replaces it."""
    return None if value is None else str(value)


def _last_test_view(last_test: dict, fingerprint: str) -> dict:
    view = {key: last_test.get(key) for key in ("ok", "message", "tested_user", "mapped_role", "tested_at")}
    view["current"] = bool(last_test) and last_test.get("fingerprint") == fingerprint
    return view


# ── LDAP ────────────────────────────────────────────────────────────────────

def _ldap_response(db: Session) -> LdapConfigResponse:
    config = ldap_auth.load_config(db)
    fingerprint = ldap_auth.config_fingerprint(config, ldap_auth.load_bind_password(db))
    return LdapConfigResponse(
        **config,
        bind_password_configured=ldap_auth.bind_password_configured(db),
        active=ldap_auth.ldap_sign_in_active(db),
        last_test=_last_test_view(ldap_auth.load_last_test(db), fingerprint),
    )


def _ldap_proposed(db: Session, data) -> tuple[dict, str, str | None]:
    """Validated proposed config, the bind password it uses, and the secret input."""
    secret_input = _secret_input(data.bind_password)
    try:
        config = ldap_auth.validate_config(data.model_dump(exclude={"bind_password", "test_username", "test_password"}))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    password = ldap_auth.load_bind_password(db) if secret_input is None else secret_input
    return config, password, secret_input


@router.get("/ldap", response_model=LdapConfigResponse, dependencies=[Depends(_ldap_gate)])
def get_ldap(db: Session = Depends(get_db), _: User = Depends(get_session_user)):
    return _ldap_response(db)


@router.put("/ldap", response_model=LdapConfigResponse, dependencies=[Depends(_ldap_gate)])
def update_ldap(data: LdapConfigUpdate, request: Request, db: Session = Depends(get_db),
                actor: User = Depends(get_session_user)):
    before = ldap_auth.load_config(db)
    config, password, secret_input = _ldap_proposed(db, data)
    if config["enabled"]:
        last_test = ldap_auth.load_last_test(db)
        if not last_test.get("ok") or last_test.get("fingerprint") != ldap_auth.config_fingerprint(config, password):
            raise HTTPException(409, TEST_REQUIRED)
    ldap_auth.save_config(db, config, secret_input)
    details = {"changed": changed_fields(before, config), "bind_password": secret_input is not None}
    if before.get("enabled") != config["enabled"]:
        audit(db, "ldap.sign_in_enabled" if config["enabled"] else "ldap.sign_in_disabled", actor=actor,
              target_type="provider", target="ldap", request=request)
    audit(db, "ldap.config_updated", actor=actor, target_type="provider", target="ldap", details=details, request=request)
    db.commit()
    return _ldap_response(db)


@router.post("/ldap/test", response_model=LdapTestResponse, dependencies=[Depends(_ldap_gate)])
def test_ldap(data: LdapTestRequest, request: Request, db: Session = Depends(get_db),
              actor: User = Depends(get_session_user)):
    config, password, _secret = _ldap_proposed(db, data)
    result = ldap_auth.run_test(config, password, data.test_username or "", data.test_password or "")
    fingerprint = ldap_auth.config_fingerprint(config, password)
    ldap_auth.store_last_test(db, result, fingerprint)
    audit(db, "ldap.tested", actor=actor, target_type="provider", target="ldap",
          details={"ok": result["ok"], "tested_user": result.get("tested_user"),
                   "mapped_role": result.get("mapped_role")}, request=request)
    db.commit()
    return LdapTestResponse(**{key: result.get(key) for key in LdapTestResponse.model_fields})


# ── Microsoft Entra ID ──────────────────────────────────────────────────────

def _entra_response(db: Session, actor: User) -> EntraConfigResponse:
    config = entra_auth.load_config(db)
    secret = entra_auth.load_client_secret(db)
    fingerprint = entra_auth.config_fingerprint(config, secret)
    draft = entra_auth.load_draft(db, actor.id)
    view = None
    if draft:
        draft_secret = draft["secret_input"] or secret
        view = EntraTestDraft(
            **draft["config"], draft_id=draft["draft_id"], client_secret_configured=bool(draft_secret),
            last_test=_last_test_view(draft.get("last_test", {}), entra_auth.config_fingerprint(draft["config"], draft_secret)),
        )
    return EntraConfigResponse(
        **config, draft=view,
        client_secret_configured=entra_auth.client_secret_configured(db),
        active=entra_auth.entra_sign_in_active(db),
        callback_path=entra_auth.CALLBACK_PATH,
        last_test=_last_test_view(entra_auth.load_last_test(db), fingerprint),
    )


@router.get("/entra", response_model=EntraConfigResponse, dependencies=[Depends(_entra_gate)])
def get_entra(db: Session = Depends(get_db), actor: User = Depends(get_session_user)):
    return _entra_response(db, actor)


def _entra_input(data: EntraConfigUpdate, db: Session, actor: User, *, testing=False):
    draft = None
    secret_input = _secret_input(data.client_secret)
    if data.draft_id is not None:
        draft = entra_auth.load_draft(db, actor.id, data.draft_id)
        if draft is None:
            raise HTTPException(409, "Test draft expired or changed. Reload the Entra settings and test again.")
        if secret_input is None:
            secret_input = draft["secret_input"]
    try:
        # Even when sign-in is off, a draft needs all fields required to sign in.
        raw = data.model_dump(exclude={"client_secret", "draft_id"})
        config = entra_auth.validate_config({**raw, "enabled": testing or data.enabled})
        config["enabled"] = data.enabled
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    secret = entra_auth.load_client_secret(db) if secret_input is None else secret_input
    if (testing or config["enabled"]) and not secret:
        raise HTTPException(400, "A client secret is required")
    return config, secret_input, secret, draft


@router.post("/entra/draft", dependencies=[Depends(_entra_gate)])
def stage_entra_test(data: EntraConfigUpdate, db: Session = Depends(get_db),
                     actor: User = Depends(get_session_user)):
    config, secret_input, _, _ = _entra_input(data, db, actor, testing=True)
    draft_id = entra_auth.create_draft(db, actor.id, config, secret_input)
    db.commit()
    return {"draft_id": draft_id}


@router.delete("/entra/draft/{draft_id}", response_model=EntraConfigResponse, dependencies=[Depends(_entra_gate)])
def discard_entra_test(draft_id: str, db: Session = Depends(get_db), actor: User = Depends(get_session_user)):
    if entra_auth.load_draft(db, actor.id, draft_id):
        entra_auth.discard_draft(db, actor.id)
        db.commit()
    return _entra_response(db, actor)


@router.put("/entra", response_model=EntraConfigResponse, dependencies=[Depends(_entra_gate)])
def update_entra(data: EntraConfigUpdate, request: Request, db: Session = Depends(get_db),
                 actor: User = Depends(get_session_user)):
    before = entra_auth.load_config(db)
    config, secret_input, secret, draft = _entra_input(data, db, actor)
    if config["enabled"]:
        last_test = draft.get("last_test", {}) if draft else entra_auth.load_last_test(db)
        if not last_test.get("ok") or last_test.get("fingerprint") != entra_auth.config_fingerprint(config, secret):
            raise HTTPException(409, TEST_REQUIRED)
    entra_auth.save_config(db, config, secret_input)
    if draft:
        entra_auth.promote_draft_test(db, draft)
    entra_auth.discard_draft(db, actor.id)
    details = {"changed": changed_fields(before, config), "client_secret": secret_input is not None}
    if before.get("enabled") != config["enabled"]:
        audit(db, "entra.sign_in_enabled" if config["enabled"] else "entra.sign_in_disabled", actor=actor,
              target_type="provider", target="entra", request=request)
    audit(db, "entra.config_updated", actor=actor, target_type="provider", target="entra", details=details, request=request)
    db.commit()
    return _entra_response(db, actor)


# ── Audit log ───────────────────────────────────────────────────────────────

@router.get("/audit", response_model=list[AuthAuditEventResponse], dependencies=[Depends(_any_access_feature)])
def list_audit_events(limit: int = 200, db: Session = Depends(get_db), _: User = Depends(get_session_user)):
    limit = max(1, min(limit, 1000))
    rows = (db.query(AuthAuditEvent)
            .order_by(AuthAuditEvent.created_at.desc(), AuthAuditEvent.id.desc()).limit(limit).all())
    return [
        AuthAuditEventResponse(
            id=row.id, created_at=row.created_at, actor_username=row.actor_username, action=row.action,
            target_type=row.target_type, target=row.target,
            details=json.loads(row.details_json) if row.details_json else None, ip_address=row.ip_address,
        )
        for row in rows
    ]
