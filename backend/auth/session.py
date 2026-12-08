"""Session cookie issuing shared by local, LDAP and Entra ID sign-in."""
from datetime import datetime

from fastapi import Request, Response

from ..config import settings
from ..models import User
from .dependencies import SESSION_COOKIE_NAME
from .jwt_handler import create_access_token


def should_use_secure_cookie(request: Request) -> bool:
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return forwarded_proto == "https" or request.url.scheme == "https"


def issue_session(response: Response, request: Request, user: User) -> str:
    user.last_login = datetime.utcnow()
    access_token = create_access_token(subject=user.username)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=should_use_secure_cookie(request),
        samesite="lax",
        path="/",
        max_age=settings.access_token_expire_minutes * 60,
    )
    return access_token
