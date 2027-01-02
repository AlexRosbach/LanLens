"""
Database migration — applies incremental schema changes to existing databases.
Called from entrypoint.sh after init_db.py on every container start.
All migrations are idempotent (safe to run multiple times).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
os.environ.setdefault("SECRET_KEY", "init-placeholder-32chars-do-not-use")

from sqlalchemy import text, inspect as sa_inspect
from sqlalchemy.exc import DBAPIError
from backend.database import Base, engine, IS_SQLITE


def _column_exists(conn, table: str, column: str) -> bool:
    """Check if column exists — works for SQLite and MariaDB/MySQL."""
    try:
        # Inspect on this connection: another one would not see, or could wait
        # for, changes of the running transaction.
        inspector = sa_inspect(conn)
        cols = [c["name"] for c in inspector.get_columns(table)]
        return column in cols
    except Exception:
        # Fallback to SQLite PRAGMA
        try:
            result = conn.execute(text("SELECT name FROM pragma_table_info(:table)"), {"table": table})
            return any(row[0] == column for row in result)
        except Exception:
            return False


def _table_exists(conn, table: str) -> bool:
    """Check if table exists — works for SQLite and MariaDB/MySQL."""
    try:
        # Inspect on this connection: another one would not see, or could wait
        # for, changes of the running transaction.
        inspector = sa_inspect(conn)
        return inspector.has_table(table)
    except Exception:
        # Fallback to SQLite sqlite_master
        try:
            result = conn.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name=:table"), {"table": table})
            return result.first() is not None
        except Exception:
            return False


def _index_exists(conn, index: str) -> bool:
    """Check if index exists — SQLite only (skipped for other DBs)."""
    if not IS_SQLITE:
        return True  # Skip index creation for non-SQLite (handled by SQLAlchemy)
    try:
        result = conn.execute(text("SELECT name FROM sqlite_master WHERE type='index' AND name=:index"), {"index": index})
        return result.first() is not None
    except Exception:
        return False


def _create_missing_indexes() -> None:
    """Indexes added to existing tables of an external database.

    create_all() only creates them together with a new table. SQLite is
    handled by the explicit statements in migrate().
    """
    import backend.models  # noqa: F401 — registers all models
    for table in Base.metadata.sorted_tables:
        with engine.connect() as conn:
            inspector = sa_inspect(conn)
            if not inspector.has_table(table.name):
                continue
            existing = {index["name"] for index in inspector.get_indexes(table.name)}
            existing |= {constraint["name"] for constraint in inspector.get_unique_constraints(table.name)}
        for index in sorted(table.indexes, key=lambda item: item.name or ""):
            if index.name in existing:
                continue
            try:
                index.create(bind=engine)
                print(f"Migration: created index {index.name}")
            except DBAPIError as error:
                print(f"Migration: index {index.name} could not be created ({type(error.orig).__name__})")


def _timestamp_type() -> str:
    return "TIMESTAMP" if engine.dialect.name == "postgresql" else "DATETIME"


def _has_unique_device_views_constraint(conn) -> bool:
    """Returns True if the unique index on device_views(user_id, device_id) exists.
    Non-SQLite: always returns True — SQLAlchemy create_all() handles this via metadata."""
    if not IS_SQLITE:
        return True
    indexes = conn.execute(text("PRAGMA index_list(device_views)"))
    for row in indexes:
        if not row[2]:
            continue
        idx_name = row[1]
        columns = conn.execute(text("SELECT name FROM pragma_index_info(:index_name) ORDER BY seqno"), {"index_name": idx_name}).fetchall()
        if [col[0] for col in columns] == ["user_id", "device_id"]:
            return True
    return False


def migrate():
    # init_db normally creates new tables; direct upgrade invocations also work.
    from backend.models import RestApiToken
    RestApiToken.__table__.create(bind=engine, checkfirst=True)
    # New evidence tables use dialect-aware, idempotent DDL on every supported DB.
    from backend.models import AuthAuditEvent
    AuthAuditEvent.__table__.create(bind=engine, checkfirst=True)
    from backend.models import IdoitApplicationAssignment, IdoitApplicationCatalog
    IdoitApplicationCatalog.__table__.create(bind=engine, checkfirst=True)
    IdoitApplicationAssignment.__table__.create(bind=engine, checkfirst=True)
    with engine.connect() as conn:
        # ── #166 ── user management, roles and external identities ────────────
        if _table_exists(conn, "users"):
            # Literal statements only (no interpolated SQL).
            postgres = engine.dialect.name == "postgresql"
            user_columns = {
                "role": text("ALTER TABLE users ADD COLUMN role VARCHAR(16) NOT NULL DEFAULT 'admin'"),
                "is_active": text("ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT TRUE"),
                "auth_source": text("ALTER TABLE users ADD COLUMN auth_source VARCHAR(16) NOT NULL DEFAULT 'local'"),
                "external_id": text("ALTER TABLE users ADD COLUMN external_id VARCHAR(512)"),
                "display_name": text("ALTER TABLE users ADD COLUMN display_name VARCHAR(255)"),
                "email": text("ALTER TABLE users ADD COLUMN email VARCHAR(255)"),
                "updated_at": (text("ALTER TABLE users ADD COLUMN updated_at TIMESTAMP") if postgres
                               else text("ALTER TABLE users ADD COLUMN updated_at DATETIME")),
                "deactivated_at": (text("ALTER TABLE users ADD COLUMN deactivated_at TIMESTAMP") if postgres
                                   else text("ALTER TABLE users ADD COLUMN deactivated_at DATETIME")),
            }
            for column, statement in user_columns.items():
                if not _column_exists(conn, "users", column):
                    conn.execute(statement)
                    conn.commit()
                    print(f"Migration: added users.{column}")
        if _table_exists(conn, "vsphere_connections"):
            if not _column_exists(conn, "vsphere_connections", "verify_tls"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN verify_tls BOOLEAN NOT NULL DEFAULT TRUE"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "writeback_sysid"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN writeback_sysid BOOLEAN NOT NULL DEFAULT FALSE"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "sysid_field_key"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN sysid_field_key INTEGER"))
                conn.execute(text("UPDATE vsphere_connections SET writeback_sysid = FALSE"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "read_sysid"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN read_sysid BOOLEAN NOT NULL DEFAULT FALSE"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "custom_attribute_read_method"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN custom_attribute_read_method VARCHAR(16) NOT NULL DEFAULT 'vi_json'"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "attribute_mappings_json"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN attribute_mappings_json TEXT"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "device_field_mappings_json"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN device_field_mappings_json TEXT"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "auto_scan_enabled"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN auto_scan_enabled BOOLEAN NOT NULL DEFAULT FALSE"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "scan_interval_minutes"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN scan_interval_minutes INTEGER NOT NULL DEFAULT 60"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "scan_schedule_mode"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN scan_schedule_mode VARCHAR(16) NOT NULL DEFAULT 'interval'"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "scan_schedule_days"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN scan_schedule_days VARCHAR(32)"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "scan_schedule_time"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN scan_schedule_time VARCHAR(5)"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "last_scan_attempt_at"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN last_scan_attempt_at TIMESTAMP"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "scan_schedule_anchor_at"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN scan_schedule_anchor_at TIMESTAMP"))
                conn.commit()
            if not _column_exists(conn, "vsphere_connections", "visible_fields_json"):
                conn.execute(text("ALTER TABLE vsphere_connections ADD COLUMN visible_fields_json TEXT"))
                conn.commit()
        # ── v1.1.0 ── Add segment_id to devices ──────────────────────────────
        if not _column_exists(conn, "devices", "segment_id"):
            conn.execute(
                text(
                    "ALTER TABLE devices ADD COLUMN segment_id INTEGER "
                    "REFERENCES segments(id) ON DELETE SET NULL"
                )
            )
            conn.commit()
            print("Migration: added devices.segment_id")
        else:
            print("Migration: devices.segment_id already exists — skipped")

        # ── v1.2.4 ── Add server-side device view tracking ───────────────────
        # CREATE TABLE uses SQLite-specific AUTOINCREMENT syntax.
        # On MariaDB/PostgreSQL the table is already created by Base.metadata.create_all()
        # in init_db.py using dialect-aware DDL — only run this block on SQLite.
        created_device_views = False
        if IS_SQLITE and not _table_exists(conn, "device_views"):
            conn.execute(text(
                "CREATE TABLE device_views ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "viewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            created_device_views = True
            print("Migration: created device_views")
        elif not IS_SQLITE:
            print("Migration: device_views — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: device_views already exists — skipped")

        if not _has_unique_device_views_constraint(conn):
            conn.execute(text(
                "CREATE UNIQUE INDEX ix_device_views_user_device ON device_views(user_id, device_id)"
            ))
            print("Migration: created ix_device_views_user_device")
            conn.commit()
        elif created_device_views:
            conn.commit()
        else:
            print("Migration: device_views uniqueness already exists — skipped")

        # ── v1.4.0 ── Deep Scan feature tables ───────────────────────────────
        # All CREATE TABLE blocks below are SQLite-only for the same reason.
        if IS_SQLITE and not _table_exists(conn, "credentials"):
            conn.execute(text(
                "CREATE TABLE credentials ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL, "
                "credential_type VARCHAR(32) NOT NULL, "
                "username VARCHAR(128) NOT NULL, "
                "encrypted_secret TEXT NOT NULL, "
                "description TEXT, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            print("Migration: created credentials")
        elif not IS_SQLITE:
            print("Migration: credentials — skipped (non-SQLite)")
        else:
            print("Migration: credentials already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "device_deep_scan_config"):
            conn.execute(text(
                "CREATE TABLE device_deep_scan_config ("
                "device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, "
                "enabled BOOLEAN NOT NULL DEFAULT 0, "
                "credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL, "
                "scan_profile VARCHAR(64) NOT NULL DEFAULT 'os_services', "
                "auto_scan_enabled BOOLEAN NOT NULL DEFAULT 0, "
                "interval_minutes INTEGER NOT NULL DEFAULT 60, "
                "last_scan_at DATETIME"
                ")"
            ))
            print("Migration: created device_deep_scan_config")
        elif not IS_SQLITE:
            print("Migration: device_deep_scan_config — skipped (non-SQLite)")
        else:
            print("Migration: device_deep_scan_config already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "deep_scan_runs"):
            conn.execute(text(
                "CREATE TABLE deep_scan_runs ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL, "
                "profile VARCHAR(64) NOT NULL, "
                "status VARCHAR(16) NOT NULL DEFAULT 'running', "
                "started_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "finished_at DATETIME, "
                "summary_json TEXT, "
                "error_message TEXT, "
                "triggered_by VARCHAR(16) NOT NULL DEFAULT 'manual'"
                ")"
            ))
            conn.execute(text(
                "CREATE INDEX ix_deep_scan_runs_device_id ON deep_scan_runs(device_id)"
            ))
            print("Migration: created deep_scan_runs")
        elif not IS_SQLITE:
            print("Migration: deep_scan_runs — skipped (non-SQLite)")
        else:
            print("Migration: deep_scan_runs already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "deep_scan_findings"):
            conn.execute(text(
                "CREATE TABLE deep_scan_findings ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "run_id INTEGER NOT NULL REFERENCES deep_scan_runs(id) ON DELETE CASCADE, "
                "finding_type VARCHAR(32) NOT NULL, "
                "key VARCHAR(256) NOT NULL, "
                "value_json TEXT, "
                "source VARCHAR(64), "
                "observed_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text(
                "CREATE INDEX ix_deep_scan_findings_device_run "
                "ON deep_scan_findings(device_id, run_id)"
            ))
            print("Migration: created deep_scan_findings")
        elif not IS_SQLITE:
            print("Migration: deep_scan_findings — skipped (non-SQLite)")
        else:
            print("Migration: deep_scan_findings already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "device_host_relationships"):
            conn.execute(text(
                "CREATE TABLE device_host_relationships ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "child_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "host_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "relationship_type VARCHAR(32) NOT NULL DEFAULT 'vm_on_host', "
                "match_source VARCHAR(16), "
                "vm_identifier VARCHAR(256), "
                "observed_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "last_confirmed_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text(
                "CREATE UNIQUE INDEX ix_host_rel_child_host "
                "ON device_host_relationships(child_device_id, host_device_id)"
            ))
            print("Migration: created device_host_relationships")
        elif not IS_SQLITE:
            print("Migration: device_host_relationships — skipped (non-SQLite)")
        else:
            print("Migration: device_host_relationships already exists — skipped")

        # ── v1.4.1 ── Auto-scan rules ─────────────────────────────────────────
        if IS_SQLITE and not _table_exists(conn, "auto_scan_rules"):
            conn.execute(text(
                "CREATE TABLE auto_scan_rules ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL, "
                "device_class VARCHAR(64), "
                "credential_id INTEGER NOT NULL REFERENCES credentials(id) ON DELETE CASCADE, "
                "scan_profile VARCHAR(64) NOT NULL DEFAULT 'os_services', "
                "interval_minutes INTEGER NOT NULL DEFAULT 720, "
                "enabled INTEGER NOT NULL DEFAULT 1, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            print("Migration: created auto_scan_rules")
        elif not IS_SQLITE:
            print("Migration: auto_scan_rules — skipped (non-SQLite)")
        else:
            print("Migration: auto_scan_rules already exists — skipped")

        # ── v1.4.1 ── SSH key auth support for credentials ───────────────────
        if not _column_exists(conn, "credentials", "auth_method"):
            conn.execute(text(
                "ALTER TABLE credentials ADD COLUMN auth_method VARCHAR(16) NOT NULL DEFAULT 'password'"
            ))
            conn.commit()
            print("Migration: added credentials.auth_method")
        else:
            print("Migration: credentials.auth_method already exists — skipped")

        # ── v1.4.1 ── CMDB ID per device ─────────────────────────────────────
        if not _column_exists(conn, "devices", "cmdb_id"):
            conn.execute(text("ALTER TABLE devices ADD COLUMN cmdb_id VARCHAR(64)"))
            conn.commit()
            print("Migration: added devices.cmdb_id")
            # Add unique index (SQLite only — other DBs handle via SQLAlchemy)
            try:
                conn.execute(text("CREATE UNIQUE INDEX ix_devices_cmdb_id ON devices(cmdb_id)"))
                conn.commit()
            except Exception:
                pass  # Index may already exist or not supported
        else:
            print("Migration: devices.cmdb_id already exists — skipped")


        # ── v1.4.4 ── IP history per device ──────────────────────────────────
        if IS_SQLITE and not _table_exists(conn, "device_ip_history"):
            conn.execute(text(
                "CREATE TABLE device_ip_history ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "ip_address VARCHAR(45) NOT NULL, "
                "first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "seen_count INTEGER NOT NULL DEFAULT 1"
                ")"
            ))
            conn.execute(text(
                "CREATE UNIQUE INDEX ix_device_ip_history_device_ip "
                "ON device_ip_history(device_id, ip_address)"
            ))
            conn.commit()
            print("Migration: created device_ip_history")
        elif not IS_SQLITE:
            print("Migration: device_ip_history table — handled by create_all")
        else:
            print("Migration: device_ip_history already exists — skipped")

        if IS_SQLITE:
            conn.execute(text(
                "INSERT OR IGNORE INTO device_ip_history "
                "(device_id, ip_address, first_seen, last_seen, seen_count) "
                "SELECT id, ip_address, COALESCE(first_seen, CURRENT_TIMESTAMP), "
                "COALESCE(last_seen, CURRENT_TIMESTAMP), 1 "
                "FROM devices WHERE ip_address IS NOT NULL"
            ))
        elif _table_exists(conn, "device_ip_history"):
            conn.execute(text(
                "INSERT INTO device_ip_history "
                "(device_id, ip_address, first_seen, last_seen, seen_count) "
                "SELECT d.id, d.ip_address, COALESCE(d.first_seen, CURRENT_TIMESTAMP), "
                "COALESCE(d.last_seen, CURRENT_TIMESTAMP), 1 "
                "FROM devices d "
                "WHERE d.ip_address IS NOT NULL "
                "AND NOT EXISTS ("
                "SELECT 1 FROM device_ip_history h "
                "WHERE h.device_id = d.id AND h.ip_address = d.ip_address"
                ")"
            ))
        conn.commit()
        print("Migration: backfilled device_ip_history from existing device IPs")


        # ── v1.4.4 ── Service groups and custom service icons ───────────────
        if IS_SQLITE and not _table_exists(conn, "service_groups"):
            conn.execute(text(
                "CREATE TABLE service_groups ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL UNIQUE, "
                "color VARCHAR(16) DEFAULT '#6366f1', "
                "sort_order INTEGER DEFAULT 0, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.commit()
            print("Migration: created service_groups")
        elif not IS_SQLITE:
            print("Migration: service_groups — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: service_groups already exists — skipped")

        if not _column_exists(conn, "services", "icon_url"):
            conn.execute(text("ALTER TABLE services ADD COLUMN icon_url VARCHAR(2048)"))
            conn.commit()
            print("Migration: added services.icon_url")
        else:
            print("Migration: services.icon_url already exists — skipped")

        if not _column_exists(conn, "services", "service_group_id"):
            conn.execute(text("ALTER TABLE services ADD COLUMN service_group_id INTEGER REFERENCES service_groups(id) ON DELETE SET NULL"))
            conn.commit()
            print("Migration: added services.service_group_id")
        else:
            print("Migration: services.service_group_id already exists — skipped")

        # ── v1.5.0 ── i-doit one-way sync state/logs ───────────────────────
        # SQLite installations need explicit table/index creation here. Other
        # database engines rely on SQLAlchemy create_all from the app startup,
        # which keeps this migration runner safe for existing non-SQLite setups.
        if IS_SQLITE and not _table_exists(conn, "idoit_device_sync"):
            conn.execute(text(
                "CREATE TABLE idoit_device_sync ("
                "device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, "
                "status VARCHAR(32) NOT NULL DEFAULT 'never_synced', "
                "idoit_object_id VARCHAR(64), "
                "idoit_sysid VARCHAR(128), "
                "last_sync_at DATETIME, "
                "last_success_at DATETIME, "
                "last_validation_at DATETIME, "
                "last_error TEXT, "
                "last_mode VARCHAR(16), "
                "payload_hash VARCHAR(64), "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.commit()
            print("Migration: created idoit_device_sync")
        elif not IS_SQLITE:
            print("Migration: idoit_device_sync — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: idoit_device_sync already exists — skipped")

        if _table_exists(conn, "idoit_device_sync") and not _column_exists(conn, "idoit_device_sync", "last_validation_at"):
            conn.execute(text("ALTER TABLE idoit_device_sync ADD COLUMN last_validation_at TIMESTAMP")
                         if engine.dialect.name == "postgresql"
                         else text("ALTER TABLE idoit_device_sync ADD COLUMN last_validation_at DATETIME"))
            conn.execute(text("UPDATE idoit_device_sync SET last_validation_at = last_sync_at WHERE last_validation_at IS NULL AND last_success_at IS NULL AND last_sync_at IS NOT NULL"))
            conn.commit()
            print("Migration: added idoit_device_sync.last_validation_at")

        if _table_exists(conn, "idoit_device_sync") and not _column_exists(conn, "idoit_device_sync", "idoit_sysid"):
            conn.execute(text("ALTER TABLE idoit_device_sync ADD COLUMN idoit_sysid VARCHAR(128)"))
            conn.commit()
            print("Migration: added idoit_device_sync.idoit_sysid")

        if _table_exists(conn, "idoit_device_sync") and not _column_exists(conn, "idoit_device_sync", "patch_logbook_state"):
            conn.execute(text("ALTER TABLE idoit_device_sync ADD COLUMN patch_logbook_state TEXT"))
            conn.commit()
            print("Migration: added idoit_device_sync.patch_logbook_state")

        if _table_exists(conn, "idoit_device_sync") and not _column_exists(conn, "idoit_device_sync", "vmware_os_assignment"):
            conn.execute(text("ALTER TABLE idoit_device_sync ADD COLUMN vmware_os_assignment TEXT"))
            conn.commit()
            print("Migration: added idoit_device_sync.vmware_os_assignment")

        if IS_SQLITE and not _table_exists(conn, "idoit_sync_logs"):
            conn.execute(text(
                "CREATE TABLE idoit_sync_logs ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, "
                "mode VARCHAR(16) NOT NULL, "
                "result VARCHAR(16) NOT NULL, "
                "idoit_object_id VARCHAR(64), "
                "message TEXT, "
                "details_json TEXT, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_idoit_sync_logs_device_id ON idoit_sync_logs(device_id)"))
            conn.commit()
            print("Migration: created idoit_sync_logs")
        elif not IS_SQLITE:
            print("Migration: idoit_sync_logs — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: idoit_sync_logs already exists — skipped")

        # Track webhook delivery separately from Telegram so disabled/unconfigured
        # channels do not make old notification rows look permanently pending.
        if not _column_exists(conn, "notifications", "webhook_sent"):
            conn.execute(text("ALTER TABLE notifications ADD COLUMN webhook_sent BOOLEAN NOT NULL DEFAULT FALSE"))
            conn.commit()
            print("Migration: added notifications.webhook_sent")
        else:
            print("Migration: notifications.webhook_sent already exists — skipped")
        conn.execute(text("UPDATE notifications SET webhook_sent = FALSE WHERE webhook_sent IS NULL"))
        conn.commit()

        if not _column_exists(conn, "notifications", "smtp_sent"):
            conn.execute(text("ALTER TABLE notifications ADD COLUMN smtp_sent BOOLEAN NOT NULL DEFAULT FALSE"))
            conn.commit()
            print("Migration: added notifications.smtp_sent")
        else:
            print("Migration: notifications.smtp_sent already exists — skipped")
        conn.execute(text("UPDATE notifications SET smtp_sent = FALSE WHERE smtp_sent IS NULL"))
        conn.commit()

        if not _column_exists(conn, "notifications", "event_subtype"):
            conn.execute(text("ALTER TABLE notifications ADD COLUMN event_subtype VARCHAR(64)"))
            conn.commit()
            print("Migration: added notifications.event_subtype")
        else:
            print("Migration: notifications.event_subtype already exists — skipped")

        # ── v1.5.0 ── DHCP monitor observations ────────────────────────────
        if IS_SQLITE and not _table_exists(conn, "dhcp_observations"):
            conn.execute(text(
                "CREATE TABLE dhcp_observations ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "message_type VARCHAR(32), "
                "server_ip VARCHAR(45), "
                "server_mac VARCHAR(17), "
                "client_mac VARCHAR(17), "
                "client_hostname VARCHAR(255), "
                "offered_ip VARCHAR(45), "
                "requested_ip VARCHAR(45), "
                "lease_time INTEGER, "
                "options_json TEXT NOT NULL DEFAULT '{}', "
                "observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_dhcp_observations_observed_at ON dhcp_observations(observed_at)"))
            conn.execute(text("CREATE INDEX ix_dhcp_observations_server_ip ON dhcp_observations(server_ip)"))
            conn.commit()
            print("Migration: created dhcp_observations")
        elif not IS_SQLITE:
            print("Migration: dhcp_observations — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: dhcp_observations already exists — skipped")

        # ── v1.5.6 ── Authorized DHCP server allowlist ─────────────────────
        if IS_SQLITE and not _table_exists(conn, "dhcp_authorized_servers"):
            conn.execute(text(
                "CREATE TABLE dhcp_authorized_servers ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL, "
                "server_ip VARCHAR(45), "
                "server_mac VARCHAR(17), "
                "enabled BOOLEAN NOT NULL DEFAULT 1, "
                "note TEXT, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_dhcp_authorized_servers_ip ON dhcp_authorized_servers(server_ip)"))
            conn.execute(text("CREATE INDEX ix_dhcp_authorized_servers_mac ON dhcp_authorized_servers(server_mac)"))
            conn.commit()
            print("Migration: created dhcp_authorized_servers")
        elif not IS_SQLITE:
            print("Migration: dhcp_authorized_servers — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: dhcp_authorized_servers already exists — skipped")

        # ── v1.5.0 ── Generic CMDB REST sync audit logs ────────────────────
        if IS_SQLITE and not _table_exists(conn, "cmdb_sync_logs"):
            conn.execute(text(
                "CREATE TABLE cmdb_sync_logs ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, "
                "mode VARCHAR(16) NOT NULL, "
                "result VARCHAR(16) NOT NULL, "
                "message TEXT, "
                "details_json TEXT, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_cmdb_sync_logs_device_id ON cmdb_sync_logs(device_id)"))
            conn.commit()
            print("Migration: created cmdb_sync_logs")
        elif not IS_SQLITE:
            print("Migration: cmdb_sync_logs — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: cmdb_sync_logs already exists — skipped")

        # ── v1.5.0 ── Remote Scan Nodes ───────────────────────────────────
        if IS_SQLITE and not _table_exists(conn, "scan_nodes"):
            conn.execute(text(
                "CREATE TABLE scan_nodes ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL UNIQUE, "
                "site VARCHAR(128), "
                "segment_label VARCHAR(128), "
                "token_hash VARCHAR(64) NOT NULL UNIQUE, "
                "enabled BOOLEAN NOT NULL DEFAULT TRUE, "
                "status VARCHAR(32) NOT NULL DEFAULT 'pending', "
                "last_seen DATETIME, "
                "last_ip VARCHAR(45), "
                "version VARCHAR(64), "
                "last_error TEXT, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_scan_nodes_token_hash ON scan_nodes(token_hash)"))
            conn.commit()
            print("Migration: created scan_nodes")
        elif not IS_SQLITE:
            print("Migration: scan_nodes — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: scan_nodes already exists — skipped")

        # ── v1.5.1 ── SNMP switch polling and MAC-to-port topology ─────────
        if IS_SQLITE and not _table_exists(conn, "snmp_profiles"):
            conn.execute(text(
                "CREATE TABLE snmp_profiles ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL UNIQUE, "
                "version VARCHAR(8) NOT NULL DEFAULT '2c', "
                "community VARCHAR(255) NOT NULL, "
                "port INTEGER NOT NULL DEFAULT 161, "
                "enabled BOOLEAN NOT NULL DEFAULT TRUE, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.commit()
            print("Migration: created snmp_profiles")
        elif not IS_SQLITE:
            print("Migration: snmp_profiles — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: snmp_profiles already exists — skipped")

        for column, ddl in {
            "username": "ALTER TABLE snmp_profiles ADD COLUMN username VARCHAR(255)",
            "security_level": "ALTER TABLE snmp_profiles ADD COLUMN security_level VARCHAR(32)",
            "auth_protocol": "ALTER TABLE snmp_profiles ADD COLUMN auth_protocol VARCHAR(32)",
            "auth_password": "ALTER TABLE snmp_profiles ADD COLUMN auth_password VARCHAR(255)",
            "privacy_protocol": "ALTER TABLE snmp_profiles ADD COLUMN privacy_protocol VARCHAR(32)",
            "privacy_password": "ALTER TABLE snmp_profiles ADD COLUMN privacy_password VARCHAR(255)",
        }.items():
            if _table_exists(conn, "snmp_profiles") and not _column_exists(conn, "snmp_profiles", column):
                conn.execute(text(ddl))
                conn.commit()
                print(f"Migration: added snmp_profiles.{column}")
            elif _table_exists(conn, "snmp_profiles"):
                print(f"Migration: snmp_profiles.{column} already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "snmp_switches"):
            conn.execute(text(
                "CREATE TABLE snmp_switches ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, "
                "profile_id INTEGER REFERENCES snmp_profiles(id) ON DELETE SET NULL, "
                "name VARCHAR(128) NOT NULL, "
                "host VARCHAR(255) NOT NULL UNIQUE, "
                "enabled BOOLEAN NOT NULL DEFAULT TRUE, "
                "sys_name VARCHAR(255), "
                "sys_descr TEXT, "
                "sys_object_id VARCHAR(255), "
                "last_poll_at DATETIME, "
                "last_error TEXT, "
                "last_diagnostics TEXT, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.commit()
            print("Migration: created snmp_switches")
        elif not IS_SQLITE:
            print("Migration: snmp_switches — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: snmp_switches already exists — skipped")

        if _table_exists(conn, "snmp_switches") and not _column_exists(conn, "snmp_switches", "last_diagnostics"):
            conn.execute(text("ALTER TABLE snmp_switches ADD COLUMN last_diagnostics TEXT"))
            conn.commit()
            print("Migration: added snmp_switches.last_diagnostics")
        elif _table_exists(conn, "snmp_switches"):
            print("Migration: snmp_switches.last_diagnostics already exists — skipped")

        if IS_SQLITE and not _index_exists(conn, "ix_snmp_switches_device_id_unique"):
            conn.execute(text(
                "CREATE UNIQUE INDEX ix_snmp_switches_device_id_unique "
                "ON snmp_switches(device_id) WHERE device_id IS NOT NULL"
            ))
            conn.commit()
            print("Migration: created ix_snmp_switches_device_id_unique")

        if IS_SQLITE and not _table_exists(conn, "snmp_interfaces"):
            conn.execute(text(
                "CREATE TABLE snmp_interfaces ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "switch_id INTEGER NOT NULL REFERENCES snmp_switches(id) ON DELETE CASCADE, "
                "if_index INTEGER NOT NULL, "
                "name VARCHAR(255), "
                "description TEXT, "
                "alias VARCHAR(255), "
                "if_type INTEGER, "
                "admin_status VARCHAR(32), "
                "oper_status VARCHAR(32), "
                "speed_bps INTEGER, "
                "phys_address VARCHAR(64), "
                "in_unicast_packets INTEGER, "
                "in_non_unicast_packets INTEGER, "
                "out_unicast_packets INTEGER, "
                "out_non_unicast_packets INTEGER, "
                "in_discards INTEGER, "
                "out_discards INTEGER, "
                "in_errors INTEGER, "
                "out_errors INTEGER, "
                "unknown_protocols INTEGER, "
                "crc_errors INTEGER, "
                "collision_errors INTEGER, "
                "fragment_errors INTEGER, "
                "last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE UNIQUE INDEX uq_snmp_interfaces_switch_index ON snmp_interfaces(switch_id, if_index)"))
            conn.commit()
            print("Migration: created snmp_interfaces")
        elif not IS_SQLITE:
            print("Migration: snmp_interfaces — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: snmp_interfaces already exists — skipped")

        for column, ddl in {
            "if_type": "ALTER TABLE snmp_interfaces ADD COLUMN if_type INTEGER",
            "in_unicast_packets": "ALTER TABLE snmp_interfaces ADD COLUMN in_unicast_packets INTEGER",
            "in_non_unicast_packets": "ALTER TABLE snmp_interfaces ADD COLUMN in_non_unicast_packets INTEGER",
            "out_unicast_packets": "ALTER TABLE snmp_interfaces ADD COLUMN out_unicast_packets INTEGER",
            "out_non_unicast_packets": "ALTER TABLE snmp_interfaces ADD COLUMN out_non_unicast_packets INTEGER",
            "in_discards": "ALTER TABLE snmp_interfaces ADD COLUMN in_discards INTEGER",
            "out_discards": "ALTER TABLE snmp_interfaces ADD COLUMN out_discards INTEGER",
            "in_errors": "ALTER TABLE snmp_interfaces ADD COLUMN in_errors INTEGER",
            "out_errors": "ALTER TABLE snmp_interfaces ADD COLUMN out_errors INTEGER",
            "unknown_protocols": "ALTER TABLE snmp_interfaces ADD COLUMN unknown_protocols INTEGER",
            "crc_errors": "ALTER TABLE snmp_interfaces ADD COLUMN crc_errors INTEGER",
            "collision_errors": "ALTER TABLE snmp_interfaces ADD COLUMN collision_errors INTEGER",
            "fragment_errors": "ALTER TABLE snmp_interfaces ADD COLUMN fragment_errors INTEGER",
        }.items():
            if _table_exists(conn, "snmp_interfaces") and not _column_exists(conn, "snmp_interfaces", column):
                conn.execute(text(ddl))
                conn.commit()
                print(f"Migration: added snmp_interfaces.{column}")
            elif _table_exists(conn, "snmp_interfaces"):
                print(f"Migration: snmp_interfaces.{column} already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "snmp_mac_table"):
            conn.execute(text(
                "CREATE TABLE snmp_mac_table ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "switch_id INTEGER NOT NULL REFERENCES snmp_switches(id) ON DELETE CASCADE, "
                "mac_address VARCHAR(17) NOT NULL, "
                "if_index INTEGER, "
                "vlan VARCHAR(64), "
                "learned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE UNIQUE INDEX uq_snmp_mac_switch_mac_vlan ON snmp_mac_table(switch_id, mac_address, vlan)"))
            conn.execute(text("CREATE INDEX ix_snmp_mac_table_mac ON snmp_mac_table(mac_address)"))
            conn.commit()
            print("Migration: created snmp_mac_table")
        elif not IS_SQLITE:
            print("Migration: snmp_mac_table — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: snmp_mac_table already exists — skipped")

        # ── v1.5.8 ── Custom SNMP OID/table polling ───────────────────────
        if IS_SQLITE and not _table_exists(conn, "snmp_custom_queries"):
            conn.execute(text(
                "CREATE TABLE snmp_custom_queries ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL UNIQUE, "
                "target_tag VARCHAR(64), "
                "oid VARCHAR(255) NOT NULL, "
                "query_type VARCHAR(16) NOT NULL DEFAULT 'scalar', "
                "value_type VARCHAR(32) NOT NULL DEFAULT 'text', "
                "enabled BOOLEAN NOT NULL DEFAULT TRUE, "
                "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_snmp_custom_queries_target_tag ON snmp_custom_queries(target_tag)"))
            conn.commit()
            print("Migration: created snmp_custom_queries")
        elif not IS_SQLITE:
            print("Migration: snmp_custom_queries — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: snmp_custom_queries already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "snmp_custom_results"):
            conn.execute(text(
                "CREATE TABLE snmp_custom_results ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "query_id INTEGER NOT NULL REFERENCES snmp_custom_queries(id) ON DELETE CASCADE, "
                "switch_id INTEGER NOT NULL REFERENCES snmp_switches(id) ON DELETE CASCADE, "
                "device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL, "
                "oid VARCHAR(255) NOT NULL, "
                "oid_suffix VARCHAR(255) NOT NULL DEFAULT '', "
                "value TEXT, "
                "numeric_value FLOAT, "
                "status VARCHAR(16) NOT NULL DEFAULT 'ok', "
                "error TEXT, "
                "polled_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE UNIQUE INDEX uq_snmp_custom_result_query_switch_suffix ON snmp_custom_results(query_id, switch_id, oid_suffix)"))
            conn.execute(text("CREATE INDEX ix_snmp_custom_results_switch ON snmp_custom_results(switch_id)"))
            conn.execute(text("CREATE INDEX ix_snmp_custom_results_device ON snmp_custom_results(device_id)"))
            conn.commit()
            print("Migration: created snmp_custom_results")
        elif not IS_SQLITE:
            print("Migration: snmp_custom_results — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: snmp_custom_results already exists — skipped")

        # ── v1.5.0 ── Device timeline, maintenance and ignore rules ───────
        for column, ddl in {
            "idoit_sync_enabled": "ALTER TABLE devices ADD COLUMN idoit_sync_enabled BOOLEAN NOT NULL DEFAULT FALSE",
            "ignored": "ALTER TABLE devices ADD COLUMN ignored BOOLEAN NOT NULL DEFAULT FALSE",
            "notifications_muted": "ALTER TABLE devices ADD COLUMN notifications_muted BOOLEAN NOT NULL DEFAULT FALSE",
            "maintenance_until": "ALTER TABLE devices ADD COLUMN maintenance_until DATETIME",
            "maintenance_note": "ALTER TABLE devices ADD COLUMN maintenance_note TEXT",
            "is_archived": "ALTER TABLE devices ADD COLUMN is_archived BOOLEAN NOT NULL DEFAULT FALSE",
            "archived_at": "ALTER TABLE devices ADD COLUMN archived_at DATETIME",
        }.items():
            if not _column_exists(conn, "devices", column):
                if engine.dialect.name == "postgresql":
                    ddl = ddl.replace(" DATETIME", " TIMESTAMP")
                conn.execute(text(ddl))
                conn.commit()
                print(f"Migration: added devices.{column}")
            else:
                print(f"Migration: devices.{column} already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "device_change_events"):
            conn.execute(text(
                "CREATE TABLE device_change_events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "event_type VARCHAR(64) NOT NULL, "
                "field_name VARCHAR(128), "
                "old_value TEXT, "
                "new_value TEXT, "
                "source VARCHAR(64) NOT NULL DEFAULT 'system', "
                "message TEXT, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_device_change_events_device_time ON device_change_events(device_id, created_at)"))
            conn.commit()
            print("Migration: created device_change_events")
        elif not IS_SQLITE:
            print("Migration: device_change_events — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: device_change_events already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "device_ignore_rules"):
            conn.execute(text(
                "CREATE TABLE device_ignore_rules ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL, "
                "rule_type VARCHAR(32) NOT NULL, "
                "pattern VARCHAR(255) NOT NULL, "
                "enabled BOOLEAN NOT NULL DEFAULT TRUE, "
                "mute_notifications BOOLEAN NOT NULL DEFAULT TRUE, "
                "ignore_discovery BOOLEAN NOT NULL DEFAULT FALSE, "
                "note TEXT, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.commit()
            print("Migration: created device_ignore_rules")
        elif not IS_SQLITE:
            print("Migration: device_ignore_rules — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: device_ignore_rules already exists — skipped")

        # ── v1.5.3 ── TLS metadata and ping history ───────────────────────
        timestamp_type = _timestamp_type()
        for column, ddl in {
            "tls_checked_at": f"ALTER TABLE services ADD COLUMN tls_checked_at {timestamp_type}",
            "tls_status": "ALTER TABLE services ADD COLUMN tls_status VARCHAR(32)",
            "tls_expires_at": f"ALTER TABLE services ADD COLUMN tls_expires_at {timestamp_type}",
            "tls_issuer": "ALTER TABLE services ADD COLUMN tls_issuer TEXT",
            "tls_subject": "ALTER TABLE services ADD COLUMN tls_subject TEXT",
            "tls_sans": "ALTER TABLE services ADD COLUMN tls_sans TEXT",
            "tls_self_signed": "ALTER TABLE services ADD COLUMN tls_self_signed BOOLEAN",
            "tls_error": "ALTER TABLE services ADD COLUMN tls_error TEXT",
        }.items():
            if _table_exists(conn, "services") and not _column_exists(conn, "services", column):
                # DDL comes only from the fixed migration map above; no user input.
                conn.exec_driver_sql(ddl)
                conn.commit()
                print(f"Migration: added services.{column}")
            elif _table_exists(conn, "services"):
                print(f"Migration: services.{column} already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "device_ping_samples"):
            conn.execute(text(
                "CREATE TABLE device_ping_samples ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "success BOOLEAN NOT NULL DEFAULT FALSE, "
                "latency_ms FLOAT, "
                "source VARCHAR(32) NOT NULL DEFAULT 'scan'"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_device_ping_samples_device_time ON device_ping_samples(device_id, checked_at)"))
            conn.commit()
            print("Migration: created device_ping_samples")
        elif not IS_SQLITE:
            print("Migration: device_ping_samples — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: device_ping_samples already exists — skipped")

        # ── v1.5.4 ── Optional plugin/passive-discovery observations ───────
        if IS_SQLITE and not _table_exists(conn, "passive_discovery_observations"):
            conn.execute(text(
                "CREATE TABLE passive_discovery_observations ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "protocol VARCHAR(32) NOT NULL, "
                "source_ip VARCHAR(45), "
                "source_mac VARCHAR(17), "
                "destination_ip VARCHAR(45), "
                "service_name VARCHAR(255), "
                "service_type VARCHAR(128), "
                "summary TEXT, "
                "metadata_json TEXT NOT NULL DEFAULT '{}', "
                "observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text(
                "CREATE INDEX ix_passive_discovery_protocol_time "
                "ON passive_discovery_observations(protocol, observed_at)"
            ))
            conn.execute(text(
                "CREATE INDEX ix_passive_discovery_source_ip "
                "ON passive_discovery_observations(source_ip)"
            ))
            conn.commit()
            print("Migration: created passive_discovery_observations")
        elif not IS_SQLITE:
            print("Migration: passive_discovery_observations — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: passive_discovery_observations already exists — skipped")

        # ── v1.6.0 ── SNMP interface counter trends ───────────────────────
        for column in (
            "in_packets_per_second",
            "out_packets_per_second",
            "errors_per_minute",
            "discards_per_minute",
            "layer1_errors_per_minute",
        ):
            if _table_exists(conn, "snmp_interfaces") and not _column_exists(conn, "snmp_interfaces", column):
                # Column names come exclusively from the fixed tuple above.
                conn.exec_driver_sql(f"ALTER TABLE snmp_interfaces ADD COLUMN {column} FLOAT")
                conn.commit()
                print(f"Migration: added snmp_interfaces.{column}")
            elif _table_exists(conn, "snmp_interfaces"):
                print(f"Migration: snmp_interfaces.{column} already exists — skipped")

        # ── v1.6.0 ── DNS names, aliases, and preferred device name ────────
        for column, ddl in {
            "preferred_name": "ALTER TABLE devices ADD COLUMN preferred_name VARCHAR(255)",
            "preferred_name_mode": "ALTER TABLE devices ADD COLUMN preferred_name_mode VARCHAR(16) NOT NULL DEFAULT 'automatic'",
        }.items():
            if not _column_exists(conn, "devices", column):
                if engine.dialect.name == "postgresql":
                    ddl = ddl.replace(" DATETIME", " TIMESTAMP")
                conn.execute(text(ddl))
                conn.commit()
                print(f"Migration: added devices.{column}")
            else:
                print(f"Migration: devices.{column} already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "device_dns_names"):
            conn.execute(text(
                "CREATE TABLE device_dns_names ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "name VARCHAR(255) NOT NULL, "
                "record_type VARCHAR(16) NOT NULL DEFAULT 'HOSTNAME', "
                "source VARCHAR(64) NOT NULL DEFAULT 'scanner', "
                "canonical_name VARCHAR(255), "
                "address VARCHAR(45), "
                "status VARCHAR(16) NOT NULL DEFAULT 'active', "
                "first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "CONSTRAINT uq_device_dns_name_source_address UNIQUE (device_id, name, record_type, source, address)"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_device_dns_names_name ON device_dns_names(name)"))
            conn.execute(text("CREATE INDEX ix_device_dns_names_device ON device_dns_names(device_id)"))
            conn.commit()
            print("Migration: created device_dns_names")
        elif not IS_SQLITE:
            print("Migration: device_dns_names — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: device_dns_names already exists — skipped")

        # ── v1.7.0 ── AXFR: preserve one observation per address ────────────
        if IS_SQLITE and _table_exists(conn, "device_dns_names"):
            unique_indexes = conn.execute(text("PRAGMA index_list(device_dns_names)")).fetchall()
            old_unique = False
            for index in unique_indexes:
                if index[2]:
                    columns = [row[0] for row in conn.execute(text("SELECT name FROM pragma_index_info(:name) ORDER BY seqno"), {"name": index[1]}).fetchall()]
                    if columns == ["device_id", "name", "record_type", "source"]:
                        old_unique = True
                        break
            if old_unique:
                conn.commit()
                conn.execute(text("ALTER TABLE device_dns_names RENAME TO device_dns_names_legacy"))
                conn.execute(text(
                    "CREATE TABLE device_dns_names ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                    "name VARCHAR(255) NOT NULL, record_type VARCHAR(16) NOT NULL DEFAULT 'HOSTNAME', "
                    "source VARCHAR(64) NOT NULL DEFAULT 'scanner', canonical_name VARCHAR(255), "
                    "address VARCHAR(45), status VARCHAR(16) NOT NULL DEFAULT 'active', "
                    "first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    "last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    "CONSTRAINT uq_device_dns_name_source_address UNIQUE (device_id, name, record_type, source, address)"
                    ")"
                ))
                conn.execute(text("INSERT INTO device_dns_names (id, device_id, name, record_type, source, canonical_name, address, status, first_seen, last_seen) SELECT id, device_id, name, record_type, source, canonical_name, address, status, first_seen, last_seen FROM device_dns_names_legacy"))
                conn.execute(text("DROP TABLE device_dns_names_legacy"))
                conn.execute(text("CREATE INDEX ix_device_dns_names_name ON device_dns_names(name)"))
                conn.execute(text("CREATE INDEX ix_device_dns_names_device ON device_dns_names(device_id)"))
                conn.commit()
                print("Migration: rebuilt device_dns_names for address-aware AXFR observations")

        # ── v1.6.1 ── Device manufacturer overrides and manual connect links ─
        if not _column_exists(conn, "devices", "vendor_override"):
            conn.execute(text("ALTER TABLE devices ADD COLUMN vendor_override VARCHAR(255)"))
            conn.commit()
            print("Migration: added devices.vendor_override")
        else:
            print("Migration: devices.vendor_override already exists — skipped")

        if not _column_exists(conn, "devices", "kernel_version"):
            conn.execute(text("ALTER TABLE devices ADD COLUMN kernel_version VARCHAR(255)"))
            conn.commit()
            print("Migration: added devices.kernel_version")
        else:
            print("Migration: devices.kernel_version already exists — skipped")

        if IS_SQLITE and not _table_exists(conn, "manual_connect_entries"):
            conn.execute(text(
                "CREATE TABLE manual_connect_entries ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE, "
                "label VARCHAR(128) NOT NULL, "
                "url VARCHAR(2048) NOT NULL, "
                "protocol VARCHAR(16) NOT NULL DEFAULT 'https', "
                "sort_order INTEGER NOT NULL DEFAULT 0, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text(
                "CREATE INDEX ix_manual_connect_entries_device "
                "ON manual_connect_entries(device_id)"
            ))
            conn.commit()
            print("Migration: created manual_connect_entries")
        elif not IS_SQLITE:
            print("Migration: manual_connect_entries — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: manual_connect_entries already exists — skipped")

        # ── v1.6.1 ── Outbound Windows inventory-agent enrolment ────────────
        if IS_SQLITE and not _table_exists(conn, "agent_enrollment_tokens"):
            conn.execute(text(
                "CREATE TABLE agent_enrollment_tokens ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL, "
                "token_hash VARCHAR(64) NOT NULL UNIQUE, "
                "expires_at DATETIME, revoked_at DATETIME, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "last_used_at DATETIME)"
            ))
            conn.commit()
            print("Migration: created agent_enrollment_tokens")
        elif not IS_SQLITE:
            print("Migration: agent_enrollment_tokens — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: agent_enrollment_tokens already exists — skipped")

        if _table_exists(conn, "agent_enrollment_tokens") and not _column_exists(conn, "agent_enrollment_tokens", "reusable"):
            conn.execute(text("ALTER TABLE agent_enrollment_tokens ADD COLUMN reusable BOOLEAN NOT NULL DEFAULT FALSE"))
            print("Migration: added agent_enrollment_tokens.reusable")
        if _table_exists(conn, "agent_enrollment_tokens") and not _column_exists(conn, "agent_enrollment_tokens", "usage_count"):
            conn.execute(text("ALTER TABLE agent_enrollment_tokens ADD COLUMN usage_count INTEGER NOT NULL DEFAULT 0"))
            print("Migration: added agent_enrollment_tokens.usage_count")

        if IS_SQLITE and not _table_exists(conn, "windows_agents"):
            conn.execute(text(
                "CREATE TABLE windows_agents ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "agent_id VARCHAR(64) NOT NULL UNIQUE, "
                "device_id INTEGER NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE, "
                "enrollment_token_id INTEGER REFERENCES agent_enrollment_tokens(id) ON DELETE SET NULL, "
                "secret_hash VARCHAR(64) NOT NULL, "
                "last_sequence INTEGER NOT NULL DEFAULT 0, last_seen_at DATETIME, revoked_at DATETIME, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
            ))
            conn.execute(text("CREATE INDEX ix_windows_agents_device ON windows_agents(device_id)"))
            conn.commit()
            print("Migration: created windows_agents")
        elif not IS_SQLITE:
            print("Migration: windows_agents — skipped (non-SQLite, handled by create_all)")
        else:
            print("Migration: windows_agents already exists — skipped")

        if _table_exists(conn, "windows_agents") and not _column_exists(conn, "windows_agents", "platform"):
            conn.execute(text("ALTER TABLE windows_agents ADD COLUMN platform VARCHAR(16)"))
            print("Migration: added windows_agents.platform")

        if _table_exists(conn, "windows_agents") and not _column_exists(conn, "windows_agents", "desired_report_interval_minutes"):
            conn.execute(text("ALTER TABLE windows_agents ADD COLUMN desired_report_interval_minutes INTEGER NOT NULL DEFAULT 60"))
            print("Migration: added windows_agents.desired_report_interval_minutes")

        if _table_exists(conn, "windows_agents") and not _column_exists(conn, "windows_agents", "desired_schedule_mode"):
            conn.execute(text("ALTER TABLE windows_agents ADD COLUMN desired_schedule_mode VARCHAR(16) NOT NULL DEFAULT 'interval'"))
            print("Migration: added windows_agents.desired_schedule_mode")
        if _table_exists(conn, "windows_agents") and not _column_exists(conn, "windows_agents", "desired_schedule_days"):
            conn.execute(text("ALTER TABLE windows_agents ADD COLUMN desired_schedule_days VARCHAR(32)"))
            print("Migration: added windows_agents.desired_schedule_days")
        if _table_exists(conn, "windows_agents") and not _column_exists(conn, "windows_agents", "desired_schedule_time"):
            conn.execute(text("ALTER TABLE windows_agents ADD COLUMN desired_schedule_time VARCHAR(5)"))
            print("Migration: added windows_agents.desired_schedule_time")

        # A nullable observation preserves compatibility with agents that do
        # not yet report whether their schedule is managed locally or centrally.
        # Keep each DDL statement literal; identifiers never come from data.
        for column, statement in (
            ("schedule_owner", text("ALTER TABLE windows_agents ADD COLUMN schedule_owner VARCHAR(16)")),
            ("effective_report_interval_minutes", text("ALTER TABLE windows_agents ADD COLUMN effective_report_interval_minutes INTEGER")),
            ("effective_schedule_mode", text("ALTER TABLE windows_agents ADD COLUMN effective_schedule_mode VARCHAR(16)")),
            ("effective_schedule_days", text("ALTER TABLE windows_agents ADD COLUMN effective_schedule_days VARCHAR(32)")),
            ("effective_schedule_time", text("ALTER TABLE windows_agents ADD COLUMN effective_schedule_time VARCHAR(5)")),
            ("schedule_timezone", text("ALTER TABLE windows_agents ADD COLUMN schedule_timezone VARCHAR(128)")),
            ("agent_version", text("ALTER TABLE windows_agents ADD COLUMN agent_version VARCHAR(64)")),
            ("agent_build", text("ALTER TABLE windows_agents ADD COLUMN agent_build VARCHAR(128)")),
            ("agent_release_id", text("ALTER TABLE windows_agents ADD COLUMN agent_release_id VARCHAR(64)")),
            ("update_capable", text("ALTER TABLE windows_agents ADD COLUMN update_capable BOOLEAN NOT NULL DEFAULT FALSE")),
            ("update_request_id", text("ALTER TABLE windows_agents ADD COLUMN update_request_id VARCHAR(32)")),
            ("update_release_id", text("ALTER TABLE windows_agents ADD COLUMN update_release_id VARCHAR(64)")),
            ("update_version", text("ALTER TABLE windows_agents ADD COLUMN update_version VARCHAR(64)")),
            ("update_build", text("ALTER TABLE windows_agents ADD COLUMN update_build VARCHAR(128)")),
            ("update_status", text("ALTER TABLE windows_agents ADD COLUMN update_status VARCHAR(16)")),
            ("update_error_code", text("ALTER TABLE windows_agents ADD COLUMN update_error_code VARCHAR(32)")),
            ("update_requested_at", text("ALTER TABLE windows_agents ADD COLUMN update_requested_at TIMESTAMP NULL DEFAULT NULL")),
            ("update_updated_at", text("ALTER TABLE windows_agents ADD COLUMN update_updated_at TIMESTAMP NULL DEFAULT NULL")),
            ("update_offered_at", text("ALTER TABLE windows_agents ADD COLUMN update_offered_at TIMESTAMP NULL DEFAULT NULL")),
            ("slot_capable", text("ALTER TABLE windows_agents ADD COLUMN slot_capable BOOLEAN NOT NULL DEFAULT FALSE")),
            ("last_report_seconds", text("ALTER TABLE windows_agents ADD COLUMN last_report_seconds INTEGER")),
            ("last_slot_result", text("ALTER TABLE windows_agents ADD COLUMN last_slot_result VARCHAR(16)")),
            ("last_slot_result_at", text("ALTER TABLE windows_agents ADD COLUMN last_slot_result_at TIMESTAMP NULL DEFAULT NULL")),
        ):
            if _table_exists(conn, "windows_agents") and not _column_exists(conn, "windows_agents", column):
                conn.execute(statement)
                print(f"Migration: added windows_agents.{column}")

        # ── v1.7.0 ── Saved device queries and custom dashboards ──────────
        if IS_SQLITE and not _table_exists(conn, "saved_device_queries"):
            conn.execute(text(
                "CREATE TABLE saved_device_queries ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL UNIQUE, description TEXT, "
                "filters_json TEXT NOT NULL DEFAULT '[]', "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_saved_device_queries_name ON saved_device_queries(name)"))
            conn.commit()
            print("Migration: created saved_device_queries")
        elif not IS_SQLITE:
            print("Migration: saved_device_queries — skipped (non-SQLite, handled by create_all)")

        if IS_SQLITE and not _table_exists(conn, "custom_dashboards"):
            conn.execute(text(
                "CREATE TABLE custom_dashboards ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "name VARCHAR(128) NOT NULL UNIQUE, description TEXT, "
                "filters_json TEXT NOT NULL DEFAULT '[]', "
                "columns_json TEXT NOT NULL DEFAULT '[]', "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
                ")"
            ))
            conn.execute(text("CREATE INDEX ix_custom_dashboards_name ON custom_dashboards(name)"))
            conn.commit()
            print("Migration: created custom_dashboards")
        elif not IS_SQLITE:
            print("Migration: custom_dashboards — skipped (non-SQLite, handled by create_all)")

        if _table_exists(conn, "custom_dashboards") and not _column_exists(conn, "custom_dashboards", "columns_json"):
            conn.execute(text("ALTER TABLE custom_dashboards ADD COLUMN columns_json TEXT NOT NULL DEFAULT '[]'"))
            conn.commit()
            print("Migration: added custom_dashboards.columns_json")

        # ── #196 ── staggered agent reporting ─────────────────────────────
        if _table_exists(conn, "segments") and not _column_exists(conn, "segments", "agent_report_limit"):
            conn.execute(text("ALTER TABLE segments ADD COLUMN agent_report_limit INTEGER"))
            print("Migration: added segments.agent_report_limit")

        # ── #191 ── certificate details of a service check ────────────────
        if _table_exists(conn, "services") and not _column_exists(conn, "services", "tls_details_json"):
            conn.execute(text("ALTER TABLE services ADD COLUMN tls_details_json TEXT"))
            print("Migration: added services.tls_details_json")

        if _table_exists(conn, "tls_endpoints") and not _column_exists(conn, "tls_endpoints", "last_success_at"):
            if engine.dialect.name == "postgresql":
                conn.execute(text("ALTER TABLE tls_endpoints ADD COLUMN last_success_at TIMESTAMP"))
            else:
                conn.execute(text("ALTER TABLE tls_endpoints ADD COLUMN last_success_at DATETIME"))
            # Failed checks overwrote the last good timestamp in earlier development builds.
            conn.execute(text("UPDATE tls_endpoints SET last_success_at = checked_at WHERE status = 'ok'"))
            print("Migration: added tls_endpoints.last_success_at")

        conn.commit()

    # References windows_agents, therefore created after that table is upgraded.
    from backend import models
    for model in (models.AgentReportSlot, models.TlsEndpoint, models.DeviceTypeInference, models.DeviceTypeReview,
                  models.FlowExporter, models.FlowRelation, models.FlowBucket, models.AiAnalysis):
        model.__table__.create(bind=engine, checkfirst=True)
    if engine.dialect.name in {"mysql", "mariadb"}:
        with engine.begin() as conn:
            column = next(item for item in sa_inspect(conn).get_columns("deep_scan_findings") if item["name"] == "value_json")
            if type(column["type"]).__name__ == "TEXT":
                conn.execute(text("ALTER TABLE deep_scan_findings MODIFY COLUMN value_json MEDIUMTEXT NULL"))
                print("Migration: enlarged deep_scan_findings.value_json")
    if not IS_SQLITE:
        _create_missing_indexes()


if __name__ == "__main__":
    migrate()
