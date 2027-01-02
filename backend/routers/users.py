"""User management (#166): local accounts, roles, lifecycle and audit trail.

Administrator-only via the central role policy; the whole router is hidden
(404) while the user management feature is disabled.
"""
import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..auth.dependencies import get_session_user
from ..auth.password import PasswordTooLongError, hash_password, validate_password_length
from ..database import get_db
from ..models import User
from ..schemas import (
    ManagedUserCreate,
    ManagedUserResponse,
    ManagedUserUpdate,
    MessageResponse,
    UserPasswordReset,
)
from ..services.access_control import (
    AUTH_SOURCE_LOCAL,
    FEATURE_USER_MANAGEMENT,
    ROLE_ADMIN,
    active_local_admin_count,
    audit,
    require_feature,
)

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$")
MIN_PASSWORD_LENGTH = 8


def _feature_gate(db: Session = Depends(get_db)) -> None:
    require_feature(db, FEATURE_USER_MANAGEMENT)


router = APIRouter(prefix="/api/users", tags=["users"], dependencies=[Depends(_feature_gate)])


def _get_user(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404, "User not found")
    return user


def _keeps_local_admin(db: Session, user: User) -> None:
    """Never remove the last active local administrator (sign-in fallback)."""
    if user.auth_source == AUTH_SOURCE_LOCAL and user.role == ROLE_ADMIN and user.is_active \
            and active_local_admin_count(db, exclude_user_id=user.id) == 0:
        raise HTTPException(status.HTTP_409_CONFLICT, "At least one active local administrator must remain")


def _validate_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise HTTPException(400, f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    try:
        validate_password_length(password)
    except PasswordTooLongError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("", response_model=list[ManagedUserResponse])
def list_users(db: Session = Depends(get_db), _: User = Depends(get_session_user)):
    return db.query(User).order_by(User.username.asc()).all()


@router.post("", response_model=ManagedUserResponse, status_code=201)
def create_user(data: ManagedUserCreate, request: Request, db: Session = Depends(get_db),
                actor: User = Depends(get_session_user)):
    username = data.username.strip()
    if not USERNAME_RE.match(username):
        raise HTTPException(400, "Username must be 3–64 characters: letters, digits, '.', '_', '@' or '-'")
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(409, "Username already exists")
    _validate_password(data.password)
    now = datetime.utcnow()
    user = User(
        username=username, password_hash=hash_password(data.password),
        force_password_change=data.force_password_change, role=data.role, is_active=True,
        auth_source=AUTH_SOURCE_LOCAL, display_name=(data.display_name or "").strip() or None,
        email=(data.email or "").strip() or None, created_at=now, updated_at=now,
    )
    db.add(user)
    db.flush()
    audit(db, "user.created", actor=actor, target_type="user", target=username,
          details={"role": data.role, "force_password_change": data.force_password_change}, request=request)
    db.commit()
    db.refresh(user)
    return user


@router.patch("/{user_id}", response_model=ManagedUserResponse)
def update_user(user_id: int, data: ManagedUserUpdate, request: Request, db: Session = Depends(get_db),
                actor: User = Depends(get_session_user)):
    user = _get_user(db, user_id)
    fields = data.model_dump(exclude_unset=True)
    changes: dict = {}
    if "role" in fields and fields["role"] != user.role:
        if user.auth_source != AUTH_SOURCE_LOCAL:
            raise HTTPException(400, "Roles of directory accounts come from the group mapping")
        if user.role == ROLE_ADMIN:
            _keeps_local_admin(db, user)
        changes["role"] = {"from": user.role, "to": fields["role"]}
        user.role = fields["role"]
    for key in ("display_name", "email"):
        if key in fields:
            value = (fields[key] or "").strip() or None
            if value != getattr(user, key):
                changes[key] = True
                setattr(user, key, value)
    if changes:
        user.updated_at = datetime.utcnow()
        audit(db, "user.role_changed" if "role" in changes else "user.updated", actor=actor,
              target_type="user", target=user.username, details=changes, request=request)
        db.commit()
        db.refresh(user)
    return user


@router.post("/{user_id}/deactivate", response_model=ManagedUserResponse)
def deactivate_user(user_id: int, request: Request, db: Session = Depends(get_db),
                    actor: User = Depends(get_session_user)):
    user = _get_user(db, user_id)
    if user.id == actor.id:
        raise HTTPException(400, "You cannot deactivate your own account")
    if user.is_active:
        _keeps_local_admin(db, user)
        user.is_active = False
        user.deactivated_at = user.updated_at = datetime.utcnow()
        audit(db, "user.deactivated", actor=actor, target_type="user", target=user.username,
              details={"auth_source": user.auth_source}, request=request)
        db.commit()
        db.refresh(user)
    return user


@router.post("/{user_id}/reactivate", response_model=ManagedUserResponse)
def reactivate_user(user_id: int, request: Request, db: Session = Depends(get_db),
                    actor: User = Depends(get_session_user)):
    user = _get_user(db, user_id)
    if not user.is_active:
        user.is_active = True
        user.deactivated_at = None
        user.updated_at = datetime.utcnow()
        audit(db, "user.reactivated", actor=actor, target_type="user", target=user.username,
              details={"auth_source": user.auth_source}, request=request)
        db.commit()
        db.refresh(user)
    return user


@router.post("/{user_id}/reset-password", response_model=MessageResponse)
def reset_password(user_id: int, data: UserPasswordReset, request: Request, db: Session = Depends(get_db),
                   actor: User = Depends(get_session_user)):
    user = _get_user(db, user_id)
    if user.auth_source != AUTH_SOURCE_LOCAL:
        raise HTTPException(400, "Passwords of directory accounts are managed in the directory")
    _validate_password(data.new_password)
    user.password_hash = hash_password(data.new_password)
    user.force_password_change = data.force_password_change
    user.updated_at = datetime.utcnow()
    audit(db, "user.password_reset", actor=actor, target_type="user", target=user.username,
          details={"force_password_change": data.force_password_change}, request=request)
    db.commit()
    return MessageResponse(message="Password reset")
