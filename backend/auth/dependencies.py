import hmac
from datetime import datetime
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..database import get_db
from ..config import settings
from ..models import TokenBlacklist, User
from ..services.access_control import ROLE_ADMIN, AUTH_SOURCE_LOCAL, auth_source_available, enforce_role
from ..services.api_tokens import TOKEN_PREFIX, authenticate_managed_token, require_rest_api_enabled
from .jwt_handler import decode_token

SESSION_COOKIE_NAME = "lanlens_session"
bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    user = _resolve_user(request, credentials, db)
    # Checked on every request, so deactivation, provider shutdown and role
    # changes take effect immediately for already issued sessions/tokens.
    if not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account is deactivated")
    if not auth_source_available(db, user.auth_source):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign-in provider for this account is disabled")
    enforce_role(request, user)
    return user


def _resolve_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    db: Session,
) -> User:
    # API clients may use Bearer tokens while the SPA normally authenticates via
    # the httpOnly session cookie. Keep both paths here so routers do not need to
    # care how the request was authenticated.
    bearer_token = credentials.credentials if credentials else None
    if bearer_token and settings.api_token and hmac.compare_digest(bearer_token, settings.api_token):
        require_rest_api_enabled(db)
        if settings.api_token_read_only and request.method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Persistent API token is read-only",
            )
        user = (db.query(User)
                .filter(User.role == ROLE_ADMIN, User.is_active.is_(True), User.auth_source == AUTH_SOURCE_LOCAL)
                .order_by(User.id.asc()).first())
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="No LanLens user is available for API token access",
            )
        request.state.auth_kind = "legacy_api_token"
        request.state.api_scopes = ["inventory:read"] + ([] if settings.api_token_read_only else ["scans:trigger"])
        return user

    if bearer_token and bearer_token.startswith(TOKEN_PREFIX):
        return authenticate_managed_token(bearer_token, request, db)

    token = bearer_token or request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    payload = decode_token(token)

    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Reject refresh tokens being used as access tokens
    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Logout/revocation works by blacklisting JWT IDs until they expire. This
    # keeps already-issued access tokens from remaining valid after sign-out.
    jti = payload.get("jti")
    if jti:
        blacklisted = db.query(TokenBlacklist).filter(TokenBlacklist.jti == jti).first()
        if blacklisted:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )

    username: str = payload.get("sub")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    request.state.auth_kind = "session"
    return user


def get_session_user(request: Request, user: User = Depends(get_current_user)) -> User:
    """Credential administration is exclusively available to signed-in users."""
    if getattr(request.state, "auth_kind", None) in {"managed_api_token", "legacy_api_token"}:
        raise HTTPException(403, "Sign in to manage integration tokens")
    return user


def optional_session_user(request: Request, db: Session) -> User | None:
    """Resolve the browser session without raising (used by redirect flows)."""
    try:
        return get_current_user(request, None, db)
    except HTTPException:
        return None
