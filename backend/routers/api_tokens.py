"""One-time scoped token issuance and integration discovery."""
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user, get_session_user
from ..config import settings
from ..database import get_db
from ..models import RestApiToken, User
from ..services.api_tokens import capabilities, require_rest_api_enabled, rest_api_enabled, token_digest, token_scopes

router = APIRouter(prefix="/api/api-tokens", tags=["integration-tokens"])
integration_router = APIRouter(prefix="/api/integrations", tags=["integrations"])


class ApiTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    scopes: list[Literal["inventory:read", "scans:trigger"]] = Field(default_factory=lambda: ["inventory:read"], min_length=1, max_length=2)
    expires_in_days: int | None = Field(default=90, ge=1, le=3650, strict=True)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        value = value.strip()
        if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Use a nonempty token name without control characters")
        return value

    @field_validator("scopes")
    @classmethod
    def distinct_scopes(cls, values):
        return sorted(set(values))


class ApiTokenResponse(BaseModel):
    id: int
    name: str
    token_prefix: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None

    @field_serializer("created_at", "expires_at", "last_used_at", "revoked_at")
    def utc_timestamp(self, value):
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")


class ApiTokenCreated(ApiTokenResponse):
    token: str


class ApiTokenList(BaseModel):
    enabled: bool
    legacy_configured: bool
    legacy_read_only: bool
    tokens: list[ApiTokenResponse]


def metadata(token: RestApiToken) -> ApiTokenResponse:
    return ApiTokenResponse(
        id=token.id, name=token.name, token_prefix=token.token_prefix, scopes=token_scopes(token),
        created_at=token.created_at, expires_at=token.expires_at,
        last_used_at=token.last_used_at, revoked_at=token.revoked_at,
    )


def private_response(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


@router.get("", response_model=ApiTokenList)
def list_tokens(response: Response, db: Session = Depends(get_db), user: User = Depends(get_session_user)):
    private_response(response)
    rows = db.query(RestApiToken).filter(RestApiToken.user_id == user.id).order_by(RestApiToken.created_at.desc(), RestApiToken.id.desc()).all()
    return ApiTokenList(enabled=rest_api_enabled(db), legacy_configured=bool(settings.api_token),
                        legacy_read_only=settings.api_token_read_only, tokens=[metadata(row) for row in rows])


@router.post("", response_model=ApiTokenCreated, status_code=201)
def create_token(data: ApiTokenCreate, response: Response, db: Session = Depends(get_db), user: User = Depends(get_session_user)):
    require_rest_api_enabled(db)
    now = datetime.utcnow()
    active = db.query(RestApiToken).filter(RestApiToken.user_id == user.id, RestApiToken.revoked_at.is_(None)).count()
    if active >= 100:
        raise HTTPException(409, "Revoke unused tokens before creating another (maximum 100 unrevoked tokens)")
    prefix = "llapi_" + secrets.token_hex(8)
    raw = prefix + "_" + secrets.token_urlsafe(32)
    token = RestApiToken(user_id=user.id, name=data.name, token_prefix=prefix, token_hash=token_digest(raw),
                         scopes_json=json.dumps(data.scopes), created_at=now,
                         expires_at=now + timedelta(days=data.expires_in_days) if data.expires_in_days is not None else None)
    db.add(token)
    db.commit()
    db.refresh(token)
    private_response(response)
    # The raw value is returned only by this successful creation response. The
    # database, subsequent reads and revoke responses contain only its hash/label.
    return ApiTokenCreated(**metadata(token).model_dump(), token=raw)


@router.delete("/{token_id}", response_model=ApiTokenResponse)
def revoke_token(token_id: int, response: Response, db: Session = Depends(get_db), user: User = Depends(get_session_user)):
    token = db.query(RestApiToken).filter(RestApiToken.id == token_id, RestApiToken.user_id == user.id).first()
    if token is None:
        raise HTTPException(404, "API token not found")
    if token.revoked_at is None:
        token.revoked_at = datetime.utcnow()
        db.commit()
        db.refresh(token)
    private_response(response)
    return metadata(token)


@integration_router.get("/capabilities")
def get_capabilities(request: Request, response: Response, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    private_response(response)
    return capabilities(request, db)
