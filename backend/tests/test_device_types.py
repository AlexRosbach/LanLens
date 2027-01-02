"""Device type estimates: quality on synthetic examples, storage and decisions (#131)."""
import json
from pathlib import Path

from backend.models import Device, DeviceChangeEvent, DeviceTypeInference, DeviceTypeReview
from backend.services import device_type_engine as engine, device_type_inference as service
from backend.services.device_classifier import classify_device
from backend.tests.insight_api import add_device, insights  # noqa: F401

EXAMPLES = json.loads((Path(__file__).parent / "fixtures" / "device_type_examples.json").read_text())["examples"]


def test_estimates_beat_the_fixed_rules_and_are_calibrated():
    """Synthetic profiles: a regression test, not a statement about real networks."""
    rows = [row for row in EXAMPLES if row["split"] == "validation"]
    results = []
    for row in rows:
        estimate = engine.estimate(engine.bounded_features(row["features"]))
        results.append((row["label"], estimate["predicted_class"], estimate["confidence"]))
    quality = engine.calibration(results)
    rules = sum(engine.base_class(classify_device(row["features"]["vendor"], (row["features"]["names"] or [""])[0], row["features"]["ports"])) == row["label"]
                for row in rows) / len(rows)
    assert quality["accuracy"] > 0.8 > rules and quality["calibration_error"] < 0.12
    sure = [label == predicted for label, predicted, confidence in results if predicted != "Unknown" and confidence >= 0.85]
    assert len(sure) > len(rows) / 4 and sum(sure) / len(sure) > 0.9


def test_nothing_known_stays_unknown():
    estimate = engine.estimate(engine.bounded_features({}))
    assert estimate["predicted_class"] == "Unknown" and estimate["evidence"] == []
    assert abs(sum(estimate["distribution"].values()) - 1) < 0.01


def printer(db, number, **values):
    return add_device(db, number, f"npi{number}a2c1", ports=(80, 515, 631, 9100), vendor="Hewlett Packard", **values)


def test_review_changes_the_class_only_after_a_decision(insights):
    client, sessions = insights
    with sessions() as db:
        ids = [printer(db, number).id for number in (1, 2, 3)]
        documented = printer(db, 4, device_class="Server", is_registered=True).id
    assert client.post("/api/device-types/recalculate", json={}).json() == {"evaluated": 4, "pending": 3, "applied": 0}
    data = client.get("/api/device-types").json()
    assert data["total"] == 3 and data["counts"] == {"pending": 3, "documented": 1, "differs": 1}
    item = data["items"][0]
    assert item["predicted_class"] == "Printer" and item["device_class"] == "Unknown" and item["evidence"]
    assert client.get("/api/device-types", params={"status": "differs"}).json()["items"][0]["device_id"] == documented

    review = lambda **body: client.post("/api/device-types/review", json=body)  # noqa: E731
    assert review(device_ids=ids[:1], decision="accept").json() == {"changed": 1}
    assert review(device_ids=ids[1:2], decision="reject").json() == {"changed": 1}
    assert review(device_ids=ids[2:], decision="accept", device_class="IoT").json() == {"changed": 1}
    assert review(device_ids=ids, decision="accept", device_class="IoT").status_code == 422
    with sessions() as db:
        classes = {device.id: device.device_class for device in db.query(Device)}
        assert [classes[key] for key in (*ids, documented)] == ["Printer", "Unknown", "IoT", "Server"]
        assert db.query(DeviceChangeEvent).filter_by(event_type="device_class_changed").count() == 2
    # Decisions survive the next run.
    client.post("/api/device-types/recalculate", json={})
    states = [client.get(f"/api/device-types/{key}").json()["review_status"] for key in ids]
    assert states == ["accepted", "rejected", "rejected"]
    log = client.get("/api/device-types/reviews").json()
    assert (log["total"], log["items"][0]["previous_class"], log["items"][0]["username"]) == (3, "Unknown", "tester")
    quality = client.get("/api/device-types/config").json()["quality"]
    assert quality["examples"] == 1 and quality["accuracy"] == 0


def test_automatic_rule_touches_only_unknown_devices(insights):
    client, sessions = insights
    with sessions() as db:
        unknown, known = printer(db, 1).id, printer(db, 2, device_class="Server").id
    assert client.put("/api/device-types/config", json={"high_threshold": 0.6, "medium_threshold": 0.9}).status_code == 422
    client.put("/api/device-types/config", json={"high_threshold": 0.7, "medium_threshold": 0.6, "auto_apply": True})
    assert client.post("/api/device-types/recalculate", json={}).json()["applied"] == 1
    with sessions() as db:
        assert (db.get(Device, unknown).device_class, db.get(Device, known).device_class) == ("Printer", "Server")
        assert db.query(DeviceTypeReview).one().decision == "applied"
        # An applied estimate is no proof of its own accuracy.
        assert service.local_quality(db)["examples"] == 0
        db.delete(db.get(Device, unknown))
        db.commit()
        assert db.query(DeviceTypeInference).count() == 1 and db.query(DeviceTypeReview).one().device_id is None
