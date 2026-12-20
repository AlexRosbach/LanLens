"""One in-memory database behind the routers of certificates, estimates, traffic and AI analysis."""
import json
import os
from datetime import datetime

os.environ.setdefault("SECRET_KEY", "insight-tests-only-not-a-production-secret")

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import DeepScanFinding, DeepScanRun, Device, PortScan, Setting, User
from backend.routers import ai_analysis, certificates, device_types, traffic

FEATURES = ("show_certificates_nav", "show_device_type_estimates", "show_traffic_nav", "show_ai_analysis_nav")


@pytest.fixture
def insights(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    event.listen(engine, "connect", lambda connection, _: connection.execute("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    for module in ("backend.routers.certificates", "backend.services.flow_collector", "backend.services.ai_analysis"):
        monkeypatch.setattr(f"{module}.SessionLocal", sessions)
    with sessions() as db:
        db.add_all([Setting(key=key, value="true") for key in ("advanced_view_enabled", *FEATURES)])
        db.add(User(id=1, username="tester", password_hash="unused"))
        db.commit()

    def database():
        with sessions() as db:
            yield db

    app = FastAPI()
    for module in (certificates, device_types, traffic, ai_analysis):
        app.include_router(module.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: User(id=1, username="tester", password_hash="unused")
    with TestClient(app) as client:
        yield client, sessions
    engine.dispose()


def add_device(db, number, hostname, ports=(), **values):
    device = Device(mac_address=f"02:00:00:00:00:{number:02x}", hostname=hostname, ip_address=f"192.168.10.{number}", **values)
    db.add(device)
    db.flush()
    if ports:
        db.add(PortScan(device_id=device.id, open_ports=json.dumps([{"port": port, "protocol": "tcp", "state": "open"} for port in ports])))
    db.commit()
    return device


def add_finding(db, device, kind, key, value, when=None, source="lanlens_windows_agent"):
    when = when or datetime.utcnow()
    run = DeepScanRun(device_id=device.id, profile="full", status="done", started_at=when)
    db.add(run)
    db.flush()
    db.add(DeepScanFinding(device_id=device.id, run_id=run.id, finding_type=kind, key=key, value_json=json.dumps(value), observed_at=when, source=source))
    db.commit()
    return run
