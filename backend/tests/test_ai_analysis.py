"""Optional AI analysis: what is sent, what is stored and what is refused (#96)."""
import asyncio
import json
import time

import httpx
import pytest

from backend.models import AiAnalysis, DeviceChangeEvent, Setting
from backend.services import ai_analysis, ai_provider
from backend.services.ai_provider import AiError, AiSettings, check_addresses, complete, parse_json, validate_base_url
from backend.tests.insight_api import add_device, insights  # noqa: F401

LOCAL = {"provider": "ollama", "base_url": "http://127.0.0.1:11434", "model": "llama3.1:8b"}


def camera(sessions):
    with sessions() as db:
        device = add_device(db, 61, "cam-hof", vendor="Example", device_class="Camera", password_location="Safe 7", notes="owner Anna")
        event = DeviceChangeEvent(device_id=device.id, event_type="ports_changed", old_value="80", new_value="23, 80", source="scan", message="cam-hof")
        db.add(event)
        db.commit()
        return device.id, event.id


def finished(client, analysis_id):
    deadline = time.monotonic() + 10
    while (row := client.get(f"/api/ai-analysis/{analysis_id}").json())["status"] == "running" and time.monotonic() < deadline:
        time.sleep(0.02)
    return row


def test_analysis_sends_stand_ins_and_shows_real_names(insights, monkeypatch):
    client, sessions = insights
    device, event = camera(sessions)
    request = {"kind": "anomalies", "hours": 24, "language": "de"}
    assert client.post("/api/ai-analysis", json=request).status_code == 400  # no model yet
    assert client.put("/api/ai-analysis/config", json=LOCAL).status_code == 200
    preview = client.post("/api/ai-analysis/preview", json=request).json()
    sent = []

    async def model(settings, system, user):
        sent.append((system, json.loads(user)))
        return json.dumps({"summary": f"device-{device} opened Telnet", "findings": [
            {"title": f"device-{device}: port 23", "severity": "high", "confidence": 0.7, "evidence": [f"E{event}", "E999"]},
            {"title": "Invented", "severity": "high", "evidence": ["D999"]}]})
    monkeypatch.setattr(ai_analysis, "complete", model)
    started = client.post("/api/ai-analysis", json=request)
    assert started.status_code == 202
    row = finished(client, started.json()["id"])
    assert row["status"] == "done", row["error"]
    assert (preview["system"], preview["data"]) == sent[0] == (row["sent"]["system"], row["sent"]["data"])
    for secret in ("cam-hof", "192.168.10.61", "02:00:00", "Safe 7", "Anna"):
        assert secret not in json.dumps(sent)
    result = row["result"]
    assert (result["summary"], result["dropped"]) == ("cam-hof opened Telnet", 1)
    assert [(item["title"], item["evidence"]) for item in result["findings"]] == [("cam-hof: port 23", [f"E{event}"])]
    assert row["evidence"][f"E{event}"]["device_id"] == device
    assert client.delete(f"/api/ai-analysis/{row['id']}").status_code == 200
    assert client.get("/api/ai-analysis").json()["total"] == 0


def test_failures_are_stored_with_a_reason(insights, monkeypatch):
    client, sessions = insights
    camera(sessions)
    client.put("/api/ai-analysis/config", json=LOCAL)

    async def broken(*_):
        raise AiError("The provider did not answer in time")
    monkeypatch.setattr(ai_analysis, "complete", broken)
    row = finished(client, client.post("/api/ai-analysis", json={"kind": "topology"}).json()["id"])
    assert (row["status"], row["error"], row["finding_count"]) == ("error", "The provider did not answer in time", 0)
    with sessions() as db:
        db.add(AiAnalysis(kind="incidents", provider="ollama", model="x", status="running", payload_json='{"system": "", "data": {}}'))
        db.commit()
    assert client.post("/api/ai-analysis", json={"kind": "topology"}).status_code == 409
    with sessions() as db:
        ai_analysis.mark_interrupted(db)
        assert db.query(AiAnalysis).filter_by(status="running").count() == 0


def test_key_is_hidden_encrypted_and_bound_to_its_provider(insights):
    client, sessions = insights
    put = lambda **body: client.put("/api/ai-analysis/config", json={"provider": "openai", "model": "example-model", **body})  # noqa: E731
    answer = put(api_key="sk-example-not-real")
    assert answer.json()["has_api_key"] is True and "sk-example" not in answer.text
    with sessions() as db:
        assert "sk-example" not in db.get(Setting, "ai_api_key").value
    assert put(timeout_seconds=60).json()["has_api_key"] is True
    # External use needs its own switch.
    refused = client.post("/api/ai-analysis", json={"kind": "incidents"})
    assert refused.status_code == 400 and "external" in refused.json()["detail"]
    assert client.put("/api/ai-analysis/config", json={**LOCAL}).json()["has_api_key"] is False
    for url in ("ftp://host", "http://user:pass@host", "http://host?x=1", "host"):
        assert client.put("/api/ai-analysis/config", json={**LOCAL, "base_url": url}).status_code == 400, url


def test_disabled_feature_answers_403(insights):
    client, sessions = insights
    with sessions() as db:
        db.get(Setting, "show_ai_analysis_nav").value = "false"
        db.commit()
    assert {client.get("/api/ai-analysis").status_code, client.post("/api/ai-analysis", json={"kind": "topology"}).status_code,
            client.post("/api/ai-analysis/config/test").status_code} == {403}


def ask(handler, **values):
    settings = AiSettings(**{"provider": "openai_compatible", "base_url": "http://127.0.0.1:1234/v1", "model": "m", **values})
    return asyncio.run(complete(settings, "system", "user", httpx.MockTransport(handler)))


def test_provider_calls_and_errors():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})
    assert ask(handler, api_key="secret") == "{}"
    assert str(seen[0].url) == "http://127.0.0.1:1234/v1/chat/completions" and seen[0].headers["authorization"] == "Bearer secret"
    assert ask(lambda request: httpx.Response(200, json={"message": {"content": "ok"}}), provider="ollama", base_url="http://127.0.0.1:11434") == "ok"
    for response, text in ((httpx.Response(401), "API key"), (httpx.Response(302, headers={"location": "http://169.254.169.254/"}), "HTTP 302"),
                           (httpx.Response(200, json={}), "unexpected"), (httpx.Response(200, text="x" * (ai_provider.MAX_RESPONSE_BYTES + 1)), "too large")):
        with pytest.raises(AiError, match=text):
            ask(lambda request: response)
    with pytest.raises(AiError, match="external"):
        ask(handler, base_url="https://8.8.8.8/v1")
    with pytest.raises(AiError, match="https"):
        ask(handler, base_url="http://8.8.8.8/v1", allow_external=True)


def test_addresses_and_answers():
    assert check_addresses(["192.168.1.5", "127.0.0.1", "::1"]) is True and check_addresses(["8.8.8.8"]) is False
    for address in ("169.254.169.254", "::ffff:169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1"):
        with pytest.raises(AiError):
            check_addresses([address])
    assert validate_base_url("openai", "http://evil.example") == ai_provider.OPENAI_URL
    assert parse_json('<think>{no}</think>```json\n{"a": 1}\n```') == {"a": 1}
    with pytest.raises(AiError):
        parse_json("no answer")
