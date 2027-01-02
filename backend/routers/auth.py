import logging
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..auth.dependencies import SESSION_COOKIE_NAME, get_current_user, optional_session_user
from ..auth.jwt_handler import decode_token
from ..auth.password import PasswordTooLongError, hash_password, verify_password
from ..auth.session import issue_session, should_use_secure_cookie
from ..database import get_db
from ..models import TokenBlacklist, User
from ..schemas import (
    AuthProvidersResponse,
    ChangePasswordRequest,
    LoginRequest,
    MessageResponse,
    TokenResponse,
    UserResponse,
)
from ..services import entra_auth, ldap_auth
from ..services.access_control import (
    AUTH_SOURCE_ENTRA,
    AUTH_SOURCE_LDAP,
    AUTH_SOURCE_LOCAL,
    EXTERNAL_PASSWORD_HASH,
    FEATURE_ENTRA,
    ROLE_ADMIN,
    audit,
    feature_enabled,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["auth"])
_bearer = HTTPBearer(auto_error=False)

INVALID_CREDENTIALS = "Invalid username or password"


def _invalid() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS)


def sync_external_user(db: Session, *, auth_source: str, external_id: str, username: str,
                       display_name: Optional[str], email: Optional[str], role: str,
                       request: Optional[Request] = None) -> User:
    """Create or update a directory-backed account after a successful sign-in.

    Raises HTTPException(403) for deactivated accounts or username conflicts.
    """
    user = db.query(User).filter(User.auth_source == auth_source, User.external_id == external_id).first()
    if user is None:
        user = db.query(User).filter(User.username == username).first()
        # LDAP DNs change when accounts move between OUs, so LDAP may re-link by
        # username. Entra object IDs are permanent: a recycled UPN with a new
        # object ID is a different person and must not inherit the account.
        if user is not None and user.auth_source == AUTH_SOURCE_ENTRA and user.external_id:
            audit(db, "auth.username_conflict", target_type="user", target=username,
                  details={"auth_source": auth_source, "existing_source": user.auth_source}, request=request)
            db.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "This username belongs to another LanLens account")
    if user is not None and user.auth_source != auth_source:
        # Never let a directory account take over a local or other-provider account.
        audit(db, "auth.username_conflict", target_type="user", target=username,
              details={"auth_source": auth_source, "existing_source": user.auth_source}, request=request)
        db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This username belongs to another LanLens account")
    now = datetime.utcnow()
    if user is None:
        user = User(
            username=username, password_hash=EXTERNAL_PASSWORD_HASH, force_password_change=False,
            role=role, is_active=True, auth_source=auth_source, external_id=external_id,
            display_name=display_name, email=email, created_at=now, updated_at=now,
        )
        db.add(user)
        db.flush()
        audit(db, "user.provisioned", target_type="user", target=username,
              details={"auth_source": auth_source, "role": role}, request=request)
    else:
        if not user.is_active:
            audit(db, "auth.denied_inactive", target_type="user", target=user.username,
                  details={"auth_source": auth_source}, request=request)
            db.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Account is deactivated")
        if user.role != role:
            audit(db, "user.role_synced", target_type="user", target=user.username,
                  details={"auth_source": auth_source, "from": user.role, "to": role}, request=request)
            user.role = role
        if user.username != username and not db.query(User).filter(User.username == username).first():
            user.username = username
        user.external_id = external_id
        user.display_name = display_name or user.display_name
        user.email = email or user.email
        user.updated_at = now
    return user


def _ldap_login(db: Session, username: str, password: str, http_request: Request) -> User:
    config = ldap_auth.load_config(db)
    try:
        identity = ldap_auth.authenticate(config, ldap_auth.load_bind_password(db), username, password)
    except ldap_auth.LdapRoleDenied:
        audit(db, "auth.denied_no_role", target_type="user", target=username.strip().lower(),
              details={"auth_source": AUTH_SOURCE_LDAP}, request=http_request)
        db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No LanLens role is assigned to this directory account")
    except ldap_auth.LdapError as exc:
        logger.warning("LDAP sign-in unavailable: %s", exc)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Directory sign-in is temporarily unavailable")
    if identity is None:
        raise _invalid()
    return sync_external_user(
        db, auth_source=AUTH_SOURCE_LDAP, external_id=identity.dn.lower(), username=identity.username,
        display_name=identity.display_name, email=identity.email, role=identity.role, request=http_request,
    )


@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest, response: Response, http_request: Request, db: Session = Depends(get_db)):
    username = request.username.strip()
    user = db.query(User).filter(User.username == username).first()
    if user is not None and user.auth_source == AUTH_SOURCE_LOCAL:
        # Local accounts always sign in locally: the administrator fallback
        # keeps working whatever happens to LDAP or Entra ID.
        if not verify_password(request.password, user.password_hash):
            raise _invalid()
        if not user.is_active:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Account is deactivated")
    elif ldap_auth.ldap_sign_in_active(db) and (user is None or user.auth_source == AUTH_SOURCE_LDAP):
        user = _ldap_login(db, username, request.password, http_request)
    else:
        raise _invalid()

    access_token = issue_session(response, http_request, user)
    db.commit()
    return TokenResponse(access_token=access_token, force_password_change=user.force_password_change)


@router.get("/providers", response_model=AuthProvidersResponse)
def providers(db: Session = Depends(get_db)):
    """Public: which sign-in options the login page should offer."""
    return AuthProvidersResponse(
        local=True,
        ldap=ldap_auth.ldap_sign_in_active(db),
        entra=entra_auth.entra_sign_in_active(db),
    )


@router.post("/logout", response_model=MessageResponse)
def logout(
    response: Response,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Blacklist the current JWT so it cannot be reused after logout."""
    token = credentials.credentials if credentials else request.cookies.get(SESSION_COOKIE_NAME)
    payload = decode_token(token) if token else None
    if payload and payload.get("jti") and payload.get("exp"):
        expires_at = datetime.utcfromtimestamp(payload["exp"])
        # Avoid duplicates (idempotent logout)
        if not db.query(TokenBlacklist).filter(TokenBlacklist.jti == payload["jti"]).first():
            db.add(TokenBlacklist(jti=payload["jti"], expires_at=expires_at))
            db.commit()
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/change-password", response_model=MessageResponse)
def change_password(
    request: ChangePasswordRequest,
    http_request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.auth_source != AUTH_SOURCE_LOCAL:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Change this password in your directory")

    if not verify_password(request.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    if len(request.new_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 8 characters",
        )

    try:
        current_user.password_hash = hash_password(request.new_password)
    except PasswordTooLongError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    current_user.force_password_change = False
    current_user.updated_at = datetime.utcnow()
    audit(db, "user.password_changed", actor=current_user, target_type="user",
          target=current_user.username, request=http_request)
    db.commit()

    return MessageResponse(message="Password changed successfully")


# ── Microsoft Entra ID ──────────────────────────────────────────────────────

def _redirect_with(base: str, path: str, **params: str) -> RedirectResponse:
    from urllib.parse import urlencode
    target = base.rstrip("/") + path
    if params:
        target += "?" + urlencode(params)
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


@router.get("/entra/start")
async def entra_start(request: Request, mode: str = "login", draft_id: Optional[str] = None,
                      db: Session = Depends(get_db)):
    if draft_id is not None and mode != "test":
        raise HTTPException(400, "Only test sign-ins can use a draft")
    draft = None
    config = entra_auth.load_config(db)
    secret = entra_auth.load_client_secret(db)
    actor = None
    if mode == "test":
        # Test either the saved settings or this administrator's pending changes.
        actor = optional_session_user(request, db)
        if not feature_enabled(db, FEATURE_ENTRA) or actor is None or actor.role != ROLE_ADMIN:
            raise HTTPException(404, "Not found")
        if draft_id is not None:
            draft = entra_auth.load_draft(db, actor.id, draft_id)
            if draft is None:
                root = entra_auth.app_root_from_redirect(config["redirect_uri"])
                return _redirect_with(root, "/settings", entra_test="failed")
            config, secret = draft["config"], draft["secret_input"] or secret
        if not (config["tenant_id"] and config["client_id"] and config["redirect_uri"] and secret):
            raise HTTPException(400, "Save tenant, client ID, client secret and redirect URI first")
    elif mode == "login":
        if not entra_auth.entra_sign_in_active(db):
            raise HTTPException(404, "Not found")
    else:
        raise HTTPException(400, "Unknown mode")

    root = entra_auth.app_root_from_redirect(config["redirect_uri"])
    try:
        metadata = await entra_auth.fetch_metadata(config["tenant_id"])
    except entra_auth.EntraError as exc:
        logger.warning("Entra ID start failed: %s", exc)
        if mode == "test":
            entra_auth.store_last_test(db, False, str(exc), entra_auth.config_fingerprint(config, secret), draft=draft)
            audit(db, "entra.tested", actor=actor, details={"ok": False, "reason": exc.code}, request=request)
            db.commit()
            return _redirect_with(root, "/settings", entra_test="failed")
        return _redirect_with(root, "/login", sso_error=exc.code)

    flow, cookie = entra_auth.new_flow(mode, actor.username if actor else None,
                                       entra_auth.config_fingerprint(config, secret), draft_id=draft_id)
    response = RedirectResponse(entra_auth.authorization_url(metadata, config, flow), status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        entra_auth.STATE_COOKIE, cookie, max_age=entra_auth.STATE_TTL_SECONDS, httponly=True,
        secure=should_use_secure_cookie(request), samesite="lax", path="/",
    )
    return response


@router.get("/entra/callback")
async def entra_callback(
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
    db: Session = Depends(get_db),
):
    config = entra_auth.load_config(db)
    secret = entra_auth.load_client_secret(db)
    root = entra_auth.app_root_from_redirect(config["redirect_uri"]) if config["redirect_uri"] else "/"
    try:
        flow = entra_auth.read_flow(request.cookies.get(entra_auth.STATE_COOKIE), state)
    except entra_auth.EntraError as exc:
        return _finish(_redirect_with(root, "/login", sso_error=exc.code))
    mode = flow.get("mode")
    test_mode = mode == "test"
    draft = None
    if test_mode:
        actor = optional_session_user(request, db)
        if actor is None or actor.role != ROLE_ADMIN or actor.username != flow.get("actor") \
                or not feature_enabled(db, FEATURE_ENTRA):
            return _finish(_redirect_with(root, "/login", sso_error="test_session_lost"))
        if "draft_id" in flow:
            draft = entra_auth.load_draft(db, actor.id, flow["draft_id"])
            if draft is None:
                return _finish(_redirect_with(root, "/settings", entra_test="failed"))
            config, secret = draft["config"], draft["secret_input"] or secret
            root = entra_auth.app_root_from_redirect(config["redirect_uri"])
    elif not entra_auth.entra_sign_in_active(db):
        return _finish(_redirect_with(root, "/login", sso_error="disabled"))

    fingerprint = entra_auth.config_fingerprint(config, secret)
    try:
        if error:
            raise entra_auth.EntraError("provider_error", f"Microsoft returned: {error}")
        if not code:
            raise entra_auth.EntraError("code_missing")
        if fingerprint != flow.get("fp"):
            raise entra_auth.EntraError("config_changed", "Configuration changed during sign-in")
        metadata = await entra_auth.fetch_metadata(config["tenant_id"])
        id_token = await entra_auth.exchange_code(metadata, config, secret, code, flow["verifier"])
        claims = await entra_auth.validate_id_token(id_token, metadata, config, flow["nonce"])
        identity = entra_auth.identity_from_claims(claims, config)
    except entra_auth.EntraError as exc:
        logger.warning("Entra ID sign-in failed (%s): %s", exc.code, exc)
        if test_mode:
            entra_auth.store_last_test(db, False, str(exc), fingerprint, draft=draft)
            audit(db, "entra.tested", actor=actor, details={"ok": False, "reason": exc.code}, request=request)
            db.commit()
            return _finish(_redirect_with(root, "/settings", entra_test="failed"))
        if exc.code in {"no_role", "group_overage"}:
            audit(db, "auth.denied_no_role", details={"auth_source": AUTH_SOURCE_ENTRA, "reason": exc.code},
                  request=request)
            db.commit()
        return _finish(_redirect_with(root, "/login", sso_error=exc.code))

    if test_mode:
        recorded = entra_auth.store_last_test(
            db, True, f"Signed in as {identity.username}; mapped role: {identity.role}",
            fingerprint, identity.username, identity.role, draft=draft,
        )
        if not recorded:
            return _finish(_redirect_with(root, "/settings", entra_test="failed"))
        audit(db, "entra.tested", actor=actor, details={"ok": True, "mapped_role": identity.role,
                                                      "tested_user": identity.username}, request=request)
        db.commit()
        return _finish(_redirect_with(root, "/settings", entra_test="ok"))

    try:
        user = sync_external_user(
            db, auth_source=AUTH_SOURCE_ENTRA, external_id=identity.external_id, username=identity.username,
            display_name=identity.display_name, email=identity.email, role=identity.role, request=request,
        )
    except HTTPException as exc:
        reason = "inactive" if "deactivated" in str(exc.detail) else "username_conflict"
        return _finish(_redirect_with(root, "/login", sso_error=reason))
    response = _redirect_with(root, "/")
    issue_session(response, request, user)
    db.commit()
    return _finish(response)


def _finish(response: RedirectResponse) -> RedirectResponse:
    response.delete_cookie(entra_auth.STATE_COOKIE, path="/")
    return response
