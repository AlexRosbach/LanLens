"""Regression coverage for upgrading a persisted pre-1.7.0 SQLite database."""
import unittest

from sqlalchemy import create_engine, inspect, text

from backend.database import Base
import backend.models  # noqa: F401 - registers current metadata
from backend.cli import migrate_db


class LegacyDatabaseUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://")
        Base.metadata.create_all(bind=self.engine)
        with self.engine.begin() as connection:
            # Recreate the 1.6.1 agent schema exactly as it existed before the
            # platform field. init_db() intentionally creates new tables first;
            # migrate_db() must then upgrade existing tables without data loss.
            connection.execute(text("DROP TABLE windows_agents"))
            connection.execute(text(
                "CREATE TABLE windows_agents ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "agent_id VARCHAR(64) NOT NULL UNIQUE, "
                "device_id INTEGER NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE, "
                "enrollment_token_id INTEGER REFERENCES agent_enrollment_tokens(id) ON DELETE SET NULL, "
                "secret_hash VARCHAR(64) NOT NULL, "
                "last_sequence INTEGER NOT NULL DEFAULT 0, "
                "last_seen_at DATETIME, revoked_at DATETIME, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
            ))

    def tearDown(self):
        self.engine.dispose()

    def test_legacy_database_receives_agent_platform_and_vsphere_schema(self):
        original_engine, original_sqlite = migrate_db.engine, migrate_db.IS_SQLITE
        migrate_db.engine, migrate_db.IS_SQLITE = self.engine, True
        try:
            migrate_db.migrate()
        finally:
            migrate_db.engine, migrate_db.IS_SQLITE = original_engine, original_sqlite

        inspector = inspect(self.engine)
        self.assertIn("platform", {column["name"] for column in inspector.get_columns("windows_agents")})
        self.assertTrue(inspector.has_table("vsphere_connections"))
        self.assertTrue(inspector.has_table("vsphere_inventory_objects"))
        self.assertTrue(inspector.has_table("vsphere_debug_logs"))

    def test_existing_weekly_schedule_survives_anchor_migration_and_repeat(self):
        with self.engine.begin() as connection:
            connection.execute(text("ALTER TABLE vsphere_connections DROP COLUMN scan_schedule_anchor_at"))
            connection.execute(text(
                "INSERT INTO vsphere_connections (id, enabled, endpoint, username, encrypted_secret, revision, "
                "auto_scan_enabled, scan_schedule_mode, scan_schedule_days, scan_schedule_time, last_scan_attempt_at) "
                "VALUES (1, 1, 'https://vc.example.test', 'reader', 'encrypted-example', 5, 1, 'weekly', '0,4', '09:30', '2026-11-27 09:31:00')"
            ))
        original_engine, original_sqlite = migrate_db.engine, migrate_db.IS_SQLITE
        migrate_db.engine, migrate_db.IS_SQLITE = self.engine, True
        try:
            migrate_db.migrate()
            migrate_db.migrate()
        finally:
            migrate_db.engine, migrate_db.IS_SQLITE = original_engine, original_sqlite
        with self.engine.connect() as connection:
            row = connection.execute(text("SELECT * FROM vsphere_connections WHERE id=1")).mappings().one()
        self.assertIn("scan_schedule_anchor_at", row)
        self.assertIsNone(row["scan_schedule_anchor_at"])
        self.assertEqual(row["scan_schedule_time"], "09:30")
        self.assertEqual(row["scan_schedule_days"], "0,4")
        self.assertEqual(row["last_scan_attempt_at"], "2026-11-27 09:31:00")
        self.assertEqual(row["encrypted_secret"], "encrypted-example")

    def test_agent_control_columns_preserve_legacy_identity_on_repeated_upgrade(self):
        with self.engine.begin() as connection:
            connection.execute(text("INSERT INTO devices (id, mac_address) VALUES (41, '02:00:00:00:00:41')"))
            connection.execute(text("INSERT INTO windows_agents (id, agent_id, device_id, secret_hash, last_sequence) VALUES (1, 'fixture-agent', 41, 'fixture-hash', 12)"))
        original_engine, original_sqlite = migrate_db.engine, migrate_db.IS_SQLITE
        migrate_db.engine, migrate_db.IS_SQLITE = self.engine, True
        try:
            migrate_db.migrate()
            migrate_db.migrate()
        finally:
            migrate_db.engine, migrate_db.IS_SQLITE = original_engine, original_sqlite
        with self.engine.connect() as connection:
            row = connection.execute(text("SELECT * FROM windows_agents WHERE id=1")).mappings().one()
        self.assertEqual(row["agent_id"], "fixture-agent")
        self.assertEqual(row["secret_hash"], "fixture-hash")
        self.assertEqual(row["last_sequence"], 12)
        self.assertEqual(row["desired_report_interval_minutes"], 60)
        self.assertFalse(row["update_capable"])
        for column in ("schedule_owner", "effective_report_interval_minutes", "effective_schedule_mode",
                       "effective_schedule_days", "effective_schedule_time", "schedule_timezone", "agent_version",
                       "agent_build", "agent_release_id", "update_request_id", "update_release_id", "update_status",
                       "update_error_code", "update_requested_at", "update_updated_at"):
            self.assertIsNone(row[column])

    def test_existing_enrollment_tokens_receive_reuse_columns(self):
        with self.engine.begin() as connection:
            connection.execute(text("DROP TABLE agent_enrollment_tokens"))
            connection.execute(text(
                "CREATE TABLE agent_enrollment_tokens ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(128) NOT NULL, "
                "token_hash VARCHAR(64) NOT NULL UNIQUE, expires_at DATETIME, revoked_at DATETIME, "
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, last_used_at DATETIME)"
            ))
            connection.execute(text(
                "INSERT INTO agent_enrollment_tokens (id, name, token_hash) VALUES (1, 'legacy', 'hash')"
            ))
        original_engine, original_sqlite = migrate_db.engine, migrate_db.IS_SQLITE
        migrate_db.engine, migrate_db.IS_SQLITE = self.engine, True
        try:
            migrate_db.migrate()
            migrate_db.migrate()
        finally:
            migrate_db.engine, migrate_db.IS_SQLITE = original_engine, original_sqlite
        with self.engine.connect() as connection:
            row = connection.execute(text("SELECT reusable, usage_count FROM agent_enrollment_tokens WHERE id=1")).mappings().one()
        self.assertFalse(row["reusable"])
        self.assertEqual(row["usage_count"], 0)


if __name__ == "__main__":
    unittest.main()
