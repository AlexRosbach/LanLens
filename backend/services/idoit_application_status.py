"""Durable application evidence shared by inventory, dashboards and i-doit sync.

Catalog presence and a device's assignment are independent observations. Neither
is inferred from the global device sync badge or from truncated diagnostic logs.
"""
import hashlib
import json
import re
from datetime import datetime

from ..models import IdoitApplicationAssignment, IdoitApplicationCatalog, IdoitDeviceSync

CATALOG_STATES = ("present", "missing", "ambiguous", "unknown")
SYNC_STATES = ("synced", "not_synced", "error", "unknown")

# Bump whenever application-title normalization changes. Cached catalog evidence
# must never claim a stale match after the resolver has become more capable.
APPLICATION_MATCHING_REVISION = 4


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest()


def application_key(name, publisher=""):
    # Keep the existing public inventory product IDs stable.
    return _digest([name.casefold(), publisher.casefold()])


def title_key(name):
    return _digest(re.sub(r"\s+", " ", name).strip().casefold())


def version_key(version):
    return _digest(version.strip().casefold())


def source_fingerprint(config):
    # Credentials affect catalog visibility. The hash is internal, never returned
    # through inventory APIs; changing tenant or credentials invalidates evidence.
    # Keep evidence from verified HTTPS compatible, while invalidating evidence
    # gathered with either of the retired transport bypasses enabled.
    return _digest([config.base_url.rstrip("/"), config.jsonrpc_path,
                    config.api_key, config.basic_username, config.basic_password, False, False,
                    APPLICATION_MATCHING_REVISION])


def configured(config):
    return bool(config.enabled and config.base_url and config.api_key)


def iso(value):
    return value.isoformat() + "Z" if value else None


def catalog_state(resolution):
    if resolution.get("object_id"):
        return "present"
    action = resolution.get("action")
    if action == "ambiguous_match":
        return "ambiguous"
    if action in {"match_required", "catalog_empty"}:
        return "missing"
    return "unknown"


def save_catalog(db, fingerprint, names_and_resolutions, checked_at=None):
    """Store one batch without a per-application DB query or remote side effect."""
    checked_at = checked_at or datetime.utcnow()
    known = {row.name_key: row for row in db.query(IdoitApplicationCatalog).all()}
    for name, resolution in names_and_resolutions:
        key = title_key(name)
        row = known.get(key)
        if row is None:
            row = IdoitApplicationCatalog(name_key=key, name=name)
            db.add(row)
            known[key] = row
        row.name = name
        row.source_fingerprint = fingerprint
        row.status = catalog_state(resolution)
        row.object_id = str(resolution["object_id"]) if row.status == "present" else None
        row.checked_at = checked_at


def status_context(db, device_ids=None):
    # Lazy import breaks the sync -> parser -> evidence -> sync import cycle.
    from .idoit import get_config
    from .settings_helpers import is_advanced_feature_enabled

    config = get_config(db)
    fingerprint = source_fingerprint(config)
    enabled = configured(config) and is_advanced_feature_enabled(db, "show_cmdb_integrations")
    catalog = {row.name_key: row for row in db.query(IdoitApplicationCatalog)
               .filter(IdoitApplicationCatalog.source_fingerprint == fingerprint).all()} if enabled else {}
    query = db.query(IdoitApplicationAssignment).filter(
        IdoitApplicationAssignment.source_fingerprint == fingerprint)
    device_query = db.query(IdoitDeviceSync.device_id, IdoitDeviceSync.idoit_object_id)
    if device_ids is not None:
        query = query.filter(IdoitApplicationAssignment.device_id.in_(device_ids))
        device_query = device_query.filter(IdoitDeviceSync.device_id.in_(device_ids))
    assignments = {(row.device_id, row.application_key, row.version_key): row
                   for row in query.all()} if enabled else {}
    objects = dict(device_query.all()) if enabled else {}
    return {"configured": enabled, "catalog": catalog, "assignments": assignments,
            "objects": objects, "fingerprint": fingerprint,
            "refreshed_at": iso(max((row.checked_at for row in catalog.values()), default=None))}


def installation_status(context, device_id, name, publisher, version):
    catalog = context["catalog"].get(title_key(name))
    state = catalog.status if catalog else "unknown"
    assignment = context["assignments"].get((device_id, application_key(name, publisher), version_key(version)))
    sync = "unknown"
    if state == "missing":
        sync = "not_synced"
    elif (assignment and state != "unknown"
          and assignment.device_object_id == context["objects"].get(device_id)):
        # A rematched catalog product cannot inherit an old product's success.
        if state == "present" and assignment.application_object_id == catalog.object_id:
            sync = assignment.status
        elif assignment.status == "error":
            sync = "error"
    return {"catalog_status": state, "catalog_object_id": catalog.object_id if catalog else None,
            "catalog_checked_at": iso(catalog.checked_at) if catalog else None,
            "sync_status": sync,
            "sync_checked_at": iso(assignment.checked_at) if assignment and sync != "unknown" else None}


def summarize_status(rows):
    catalog_counts = dict.fromkeys(CATALOG_STATES, 0)
    sync_counts = dict.fromkeys(SYNC_STATES, 0)
    checked = []
    objects = set()
    for row in rows:
        catalog_counts[row["catalog_status"]] += 1
        sync_counts[row["sync_status"]] += 1
        if row.get("catalog_checked_at"):
            checked.append(row["catalog_checked_at"])
        if row.get("catalog_object_id"):
            objects.add(row["catalog_object_id"])
    observed = [state for state, count in catalog_counts.items() if count]
    catalog = observed[0] if len(observed) == 1 else "unknown"
    outcomes = [state for state, count in sync_counts.items() if count]
    sync = outcomes[0] if len(outcomes) == 1 else "partial" if "synced" in outcomes else "error" if "error" in outcomes else "unknown"
    return {"catalog_status": catalog, "catalog_counts": catalog_counts,
            "catalog_object_id": next(iter(objects)) if len(objects) == 1 else None,
            "catalog_checked_at": min(checked) if checked else None,
            "sync_status": sync, "sync_counts": sync_counts}


def record_sync_evidence(db, device, config, resolutions, category_entries, category_results):
    """Persist actual product/version resolution and reconciliation outcomes."""
    from .software_inventory import current_software_rows, parse_software

    fingerprint = source_fingerprint(config)
    checked_at = datetime.utcnow()
    save_catalog(db, fingerprint, list(resolutions.items()), checked_at)
    by_identity = {}
    for entry, result in zip(category_entries, category_results):
        key = (str(entry.get("application", "")), str(entry.get("assigned_version", "")).casefold())
        by_identity.setdefault(key, []).append(result.get("status"))
    resolved = {title_key(name): value for name, value in resolutions.items()}
    known = {(row.application_key, row.version_key): row
             for row in db.query(IdoitApplicationAssignment).filter_by(device_id=device.id).all()}
    state = db.get(IdoitDeviceSync, device.id)
    if not state or not state.idoit_object_id:
        return
    for finding, *_ in current_software_rows(db, [device.id]):
        for name, publisher, version, _architecture in parse_software(finding.value_json):
            resolution = resolved.get(title_key(name))
            if resolution is None:
                continue
            product_id = str(resolution.get("object_id") or "")
            outcomes = by_identity.get((product_id, version.casefold()), [])
            if catalog_state(resolution) == "missing":
                outcome = "not_synced"
            elif outcomes and all(value in {"created", "updated", "unchanged"} for value in outcomes):
                outcome = "synced"
            elif outcomes or catalog_state(resolution) == "ambiguous":
                outcome = "error"
            else:
                outcome = "unknown"
            key = (application_key(name, publisher), version_key(version))
            row = known.get(key)
            if row is None:
                row = IdoitApplicationAssignment(device_id=device.id, application_key=key[0], version_key=key[1])
                db.add(row)
                known[key] = row
            row.source_fingerprint = fingerprint
            row.device_object_id = str(state.idoit_object_id)
            row.application_object_id = product_id or None
            row.status = outcome
            row.checked_at = checked_at


def has_current_sync_evidence(db, device, config, device_object_id):
    """Whether an unchanged device can safely skip its next i-doit sync.

    Device-level success predates the per-application evidence tables.  A
    skipped sync must therefore perform one reconciliation when that evidence
    is absent, otherwise the Applications view would keep showing ``Unknown``
    forever despite a healthy historical device sync.
    """
    from .software_inventory import current_software_rows, parse_software

    if not device_object_id:
        return False
    fingerprint = source_fingerprint(config)
    catalog = {row.name_key: row for row in db.query(IdoitApplicationCatalog).filter_by(
        source_fingerprint=fingerprint).all()}
    assignments = {(row.application_key, row.version_key): row for row in db.query(
        IdoitApplicationAssignment).filter_by(device_id=device.id, source_fingerprint=fingerprint).all()}
    seen = set()
    for finding, *_ in current_software_rows(db, [device.id]):
        for name, publisher, version, _architecture in parse_software(finding.value_json):
            key = (application_key(name, publisher), version_key(version))
            if key in seen:
                continue
            seen.add(key)
            if title_key(name) not in catalog:
                return False
            assignment = assignments.get(key)
            if assignment is None or assignment.device_object_id != str(device_object_id):
                return False
    return True


async def refresh_application_catalog(db):
    """Read upstream only; never create a product or write a device assignment."""
    from .idoit import IdoitClient, get_config, idoit_sync_lock
    from .software_inventory import current_software_rows, parse_software

    async with idoit_sync_lock:
        config = get_config(db)
        if not configured(config):
            return {"status": "failed", "checked": 0, "counts": dict.fromkeys(CATALOG_STATES, 0), "checked_at": None}
        fingerprint = source_fingerprint(config)
        names = {}
        for finding, *_ in current_software_rows(db):
            for name, *_ in parse_software(finding.value_json):
                names.setdefault(title_key(name), name)
        db.rollback()  # No SQLite transaction held during remote requests.
        client = IdoitClient(config)
        results = {}
        failed = False
        try:
            await client.login()
            await client._load_application_catalog()
            for name in names.values():
                # The sync resolver enforces the same exact/normalized matching
                # and the same complete-catalog requirement for a missing result.
                results[name] = await client.resolve_application(name, create_missing=False)
        except Exception:
            failed = True
        finally:
            await client.logout_best_effort()
        for name in names.values():
            results.setdefault(name, {"action": "lookup_incomplete"})
        db.expire_all()
        if fingerprint != source_fingerprint(get_config(db)):
            return {"status": "failed", "checked": 0, "counts": {**dict.fromkeys(CATALOG_STATES, 0), "unknown": len(names)}, "checked_at": None}
        checked_at = datetime.utcnow()
        save_catalog(db, fingerprint, list(results.items()), checked_at)
        db.commit()
        counts = dict.fromkeys(CATALOG_STATES, 0)
        for value in results.values():
            counts[catalog_state(value)] += 1
        status = "failed" if failed and counts["unknown"] == len(results) else "partial" if failed or counts["unknown"] else "completed"
        return {"status": status, "checked": len(results) - counts["unknown"], "counts": counts, "checked_at": iso(checked_at)}
