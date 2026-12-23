"""Optional language model analysis (#96)."""
import asyncio
import json
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import AiAnalysis, User
from ..services import ai_analysis as service
from ..services.ai_provider import AiError, complete, is_external, validate_base_url
from ..services.certificate_inventory import set_value
from ..services.crypto import encrypt_secret

router = APIRouter(prefix="/api/ai-analysis", tags=["ai-analysis"])
_tasks: set = set()


def _require(db: Session) -> None:
    if not service.is_enabled(db):
        raise HTTPException(status_code=403, detail="AI analysis is disabled")


class AiConfig(BaseModel):
    provider: Literal["openai", "ollama", "openai_compatible"]
    base_url: str = Field(default="", max_length=500)
    model: str = Field(default="", max_length=128, pattern=r"^[A-Za-z0-9._:/@ +-]*$")
    timeout_seconds: int = Field(default=120, ge=5, le=900)
    allow_external: bool = False
    pseudonymize: bool = True
    # Missing keeps the stored key, an empty text removes it.
    api_key: Optional[str] = Field(default=None, max_length=500)


@router.get("/config")
def read_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    return service.get_config(db)


@router.put("/config")
def write_config(payload: AiConfig, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    try:
        base_url = validate_base_url(payload.provider, payload.base_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    before = service.get_config(db)
    if payload.api_key is not None:
        set_value(db, "ai_api_key", encrypt_secret(payload.api_key.strip()) if payload.api_key.strip() else "")
    elif before["has_api_key"] and (before["provider"], before["base_url"]) != (payload.provider, base_url):
        # A key must never reach another provider than the one it was entered for.
        set_value(db, "ai_api_key", "")
    for name, value in (("provider", payload.provider), ("base_url", base_url), ("model", payload.model.strip()),
                        ("timeout_seconds", str(payload.timeout_seconds)), ("allow_external", "true" if payload.allow_external else "false"),
                        ("pseudonymize", "true" if payload.pseudonymize else "false")):
        set_value(db, f"ai_{name}", value)
    db.commit()
    return service.get_config(db)


@router.post("/config/test")
async def test_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Ask the model for a short answer without any inventory data."""
    _require(db)
    try:
        settings = service.provider_settings(db)
        external = await is_external(settings)
        await complete(settings, "Answer with one JSON object.", '{"task": "Answer with {\\"ok\\": true}"}')
    except AiError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"ok": True, "external": external}


class AnalysisRequest(BaseModel):
    kind: Literal["anomalies", "topology", "incidents"]
    hours: int = Field(default=168, ge=1, le=2160)
    language: Literal["en", "de", "it", "zh"] = "en"


@router.post("/preview")
def preview(payload: AnalysisRequest, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Exactly what would be sent. Nothing leaves LanLens."""
    _require(db)
    sent = service.prepare(db, payload.kind, payload.hours, payload.language)
    return {"system": sent["system"], "data": sent["data"], "omitted": sent["omitted"], "characters": len(json.dumps(sent["data"], ensure_ascii=False))}


@router.post("", status_code=202)
async def start_analysis(payload: AnalysisRequest, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    if db.query(AiAnalysis).filter(AiAnalysis.status == "running").count():
        raise HTTPException(status_code=409, detail="An analysis is already running")
    try:
        settings = service.provider_settings(db)
        if await is_external(settings) and not settings.allow_external:
            raise AiError("Sending data to an external provider is not allowed in the settings")
    except AiError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    sent = service.prepare(db, payload.kind, payload.hours, payload.language)
    row = AiAnalysis(kind=payload.kind, provider=settings.provider, model=settings.model, status="running",
                     payload_json=json.dumps(sent, ensure_ascii=False), created_by=user.username)
    db.add(row)
    service.prune(db)
    db.commit()
    task = asyncio.create_task(service.run(row.id, settings))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return service.response(db, row)


@router.get("")
def list_analyses(offset: int = Query(0, ge=0), limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db),
                  _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    rows = db.query(AiAnalysis)
    return {"total": rows.count(), "items": [service.response(db, row) for row in rows.order_by(AiAnalysis.id.desc()).offset(offset).limit(limit)]}


@router.get("/{analysis_id}")
def get_analysis(analysis_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Findings with their evidence, and the data that was sent."""
    _require(db)
    row = db.get(AiAnalysis, analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return service.response(db, row, full=True)


@router.delete("/{analysis_id}")
def delete_analysis(analysis_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, str]:
    _require(db)
    row = db.get(AiAnalysis, analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    db.delete(row)
    db.commit()
    return {"message": "Analysis removed"}
