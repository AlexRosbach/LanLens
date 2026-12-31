"""SQLite by default; the same checks run against PostgreSQL and MariaDB when
LANLENS_TEST_DATABASE_URL points to a disposable server (#197)."""
import os
import re
import sqlite3
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path

import pytest

os.environ.setdefault("SECRET_KEY", "external-database-tests-only-not-a-secret")

from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.orm import sessionmaker

from backend import database
from backend.cli import copy_database, init_db, migrate_db, reset_password
from backend.database import Base
from backend.models import DeepScanFinding, DeepScanRun, Device, DeviceView, Setting, User, WindowsAgent

SERVER = os.environ.get("LANLENS_TEST_DATABASE_URL")
REPOSITORY = Path(__file__).resolve().parents[2]


@pytest.fixture
def empty_engine(tmp_path):
    """A new, empty database on the configured server, or a SQLite file."""
    if not SERVER:
        engine = create_engine(f"sqlite:///{tmp_path}/target.db")
        yield engine
        engine.dispose()
        return
    admin = database.create_external_engine(SERVER).execution_options(isolation_level="AUTOCOMMIT")
    name = "lanlens_test_" + uuid.uuid4().hex[:12]
    with admin.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {name}"))
    engine = database.create_external_engine(admin.url.set(database=name).render_as_string(hide_password=False))
    yield engine
    engine.dispose()
    with admin.connect() as connection:
        connection.execute(text(f"DROP DATABASE {name}"))
    admin.dispose()


def migrate(engine, monkeypatch):
    monkeypatch.setattr(migrate_db, "engine", engine)
    monkeypatch.setattr(migrate_db, "IS_SQLITE", engine.dialect.name == "sqlite")
    migrate_db.migrate()


def test_new_database_is_complete_and_restart_changes_nothing(empty_engine, monkeypatch, capsys):
    for _ in range(2):
        Base.metadata.create_all(empty_engine)
        migrate(empty_engine, monkeypatch)
    assert "could not be created" not in capsys.readouterr().out
    inspector = inspect(empty_engine)
    for table in Base.metadata.sorted_tables:
        assert {column.name for column in table.columns} <= {column["name"] for column in inspector.get_columns(table.name)}, table.name


def test_upgrade_adds_every_column_of_the_migrations(empty_engine, monkeypatch, capsys):
    """Removes each column the migrations can add, then upgrades."""
    source = (REPOSITORY / "backend/cli/migrate_db.py").read_text()
    added = sorted(set(re.findall(r"ALTER TABLE (\w+) ADD COLUMN (\w+)", source)))
    assert len(added) > 50
    Base.metadata.create_all(empty_engine)
    removed = []
    for table, column in added:
        if table not in Base.metadata.tables or column not in Base.metadata.tables[table].columns:
            continue
        try:
            with empty_engine.begin() as connection:
                connection.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
            removed.append((table, column))
        except Exception:  # used by a constraint on this database
            continue
    assert len(removed) > 40
    migrate(empty_engine, monkeypatch)
    inspector = inspect(empty_engine)
    for table, column in removed:
        assert column in {item["name"] for item in inspector.get_columns(table)}, f"{table}.{column}"
    assert "could not be created" not in capsys.readouterr().out
    with sessionmaker(bind=empty_engine)() as db:
        device = Device(mac_address="02:00:00:00:00:01")
        db.add_all([device, User(username="admin", password_hash="x")])
        db.flush()
        db.add(WindowsAgent(agent_id="a", device_id=device.id, secret_hash="x"))
        db.commit()


def test_tls_upgrade_only_backfills_confirmed_observation_times(empty_engine, monkeypatch):
    Base.metadata.create_all(empty_engine)
    with empty_engine.begin() as conn:
        conn.execute(text("ALTER TABLE tls_endpoints DROP COLUMN last_success_at"))
        conn.execute(text("INSERT INTO devices (id, mac_address) VALUES (41, '02:00:00:00:00:41')"))
        conn.execute(text("INSERT INTO tls_endpoints (device_id, port, status, checked_at) VALUES "
                          "(41, 443, 'ok', '2026-12-01 12:00:00'), (41, 8443, 'unavailable', '2026-12-02 12:00:00')"))
    migrate(empty_engine, monkeypatch)
    migrate(empty_engine, monkeypatch)
    with empty_engine.connect() as conn:
        ok, failed = conn.execute(text("SELECT checked_at, last_success_at FROM tls_endpoints ORDER BY port")).all()
        assert ok.last_success_at == ok.checked_at
        assert failed.last_success_at is None


def test_password_reset_restores_the_local_administrator(empty_engine, capsys):
    from backend.auth.password import verify_password
    Base.metadata.create_all(empty_engine)
    sessions = sessionmaker(bind=empty_engine)
    with pytest.raises(SystemExit):
        reset_password.reset_password("new-password", empty_engine)
    with sessions() as db:
        db.add(User(username="admin", password_hash="old", role="viewer", is_active=False, auth_source="ldap",
                    deactivated_at=datetime.utcnow(), force_password_change=False))
        db.commit()
    with pytest.raises(SystemExit):
        reset_password.reset_password("short", empty_engine)
    reset_password.reset_password("new-password", empty_engine)
    with sessions() as db:
        user = db.query(User).one()
        assert verify_password("new-password", user.password_hash)
        assert (user.role, user.is_active, user.auth_source, user.deactivated_at, user.force_password_change) == ("admin", True, "local", None, True)
    assert "new-password" not in capsys.readouterr().out


def test_password_reset_works_before_pending_migrations(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(64), password_hash VARCHAR(256), force_password_change BOOLEAN)"))
        connection.execute(text("INSERT INTO users VALUES (1, 'admin', 'old', 0)"))
    reset_password.reset_password("new-password", engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT password_hash FROM users")).scalar().startswith("$2")


def filled_sqlite(path):
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        db.add_all([User(id=3, username="admin", password_hash="x"), Setting(key="server_url", value="https://lanlens.example.test")])
        for index in (5, 900):
            db.add(Device(id=index, mac_address=f"02:00:00:00:00:{index % 100:02X}", hostname=f"host-ä-{index}\x00", is_online=True))
        db.flush()
        db.add(WindowsAgent(id=7, agent_id="kept-agent", device_id=900, secret_hash="kept-hash", last_sequence=41, slot_capable=True))
        db.add(DeepScanRun(id=11, device_id=900, profile="linux_agent", status="done"))
        db.flush()
        db.add(DeepScanFinding(device_id=900, run_id=11, finding_type="software", key="installed_software", value_json="x" * 150_000))
        # Left behind by versions that did not enforce foreign keys.
        db.add(DeepScanFinding(device_id=900, run_id=999, finding_type="os", key="orphan"))
        db.commit()
    engine.dispose()


def test_sqlite_inventory_moves_completely_and_numbering_continues(empty_engine, tmp_path):
    source = tmp_path / "source.db"
    filled_sqlite(source)
    before = source.read_bytes()
    notes = []
    copied = copy_database.copy_database(str(source), empty_engine, notes.append)
    assert source.read_bytes() == before
    assert copied["devices"] == 2 and copied["deep_scan_findings"] == 1
    assert notes == ["Adjusted deep_scan_findings.run_id: 1 reference(s) to deleted rows skipped"]
    with sessionmaker(bind=empty_engine)() as db:
        agent = db.query(WindowsAgent).one()
        assert (agent.id, agent.agent_id, agent.secret_hash, agent.last_sequence, agent.device_id, agent.slot_capable) == (7, "kept-agent", "kept-hash", 41, 900, True)
        assert db.get(Device, 900).hostname == "host-ä-900"
        assert len(db.query(DeepScanFinding).one().value_json) == 150_000
        device = Device(mac_address="02:00:00:00:00:FE")
        db.add(device)
        db.commit()
        assert device.id > 900
    with pytest.raises(copy_database.CopyError, match="not empty"):
        copy_database.copy_database(str(source), empty_engine)


def test_copy_refuses_unusable_sources_without_changing_the_target(empty_engine, tmp_path):
    with pytest.raises(copy_database.CopyError, match="not found"):
        copy_database.copy_database(str(tmp_path / "missing.db"), empty_engine)
    broken = tmp_path / "broken.db"
    broken.write_text("this is not a database, but it is long enough to be checked as one")
    with pytest.raises(copy_database.CopyError, match="not a readable"):
        copy_database.copy_database(str(broken), empty_engine)
    old = tmp_path / "old.db"
    with sqlite3.connect(old) as connection:
        connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)")
    with pytest.raises(copy_database.CopyError, match="not upgraded"):
        copy_database.copy_database(str(old), empty_engine)
    long = tmp_path / "long.db"
    filled_sqlite(long)
    with sqlite3.connect(long) as connection:
        connection.execute("UPDATE users SET username = ?", ("x" * 100,))
    with pytest.raises(copy_database.CopyError, match="users.username"):
        copy_database.copy_database(str(long), empty_engine)
    if inspect(empty_engine).has_table("devices"):
        with empty_engine.connect() as connection:
            assert connection.execute(select(func.count()).select_from(Device.__table__)).scalar() == 0


@pytest.mark.parametrize("value,driver", [
    ("postgresql://u:p@db/lanlens", "postgresql+psycopg"), ("postgres://u:p@db/lanlens", "postgresql+psycopg"),
    ("postgresql+psycopg2://u:p@db/lanlens", "postgresql+psycopg"), ("mysql+pymysql://u:p@db/lanlens", "mysql+pymysql"),
    ("mysql://u:p@db/lanlens", "mysql+pymysql"), ("mariadb://u:p@db/lanlens", "mariadb+pymysql")])
def test_documented_connection_strings_use_an_included_driver(value, driver, monkeypatch):
    monkeypatch.setattr(database.importlib.util, "find_spec", lambda name: None)
    assert database.resolve_database_url(value).drivername == driver


def start(**environment):
    return subprocess.run([sys.executable, "backend/cli/init_db.py"], cwd=REPOSITORY, capture_output=True, text=True, timeout=60,
                          env={**os.environ, "DB_CONNECT_TIMEOUT_SECONDS": "0", **environment})


@pytest.mark.parametrize("url,expected", [
    ("postgresql://lanlens:very-secret@127.0.0.1:1/lanlens", "Database not reachable: postgresql at 127.0.0.1:1/lanlens"),
    ("mariadb://lanlens:very-secret@127.0.0.1:1/lanlens", "Database not reachable: mariadb at 127.0.0.1:1/lanlens"),
    ("postgresql+asyncpg://lanlens:very-secret@127.0.0.1:1/lanlens", "No driver is available for 'postgresql+asyncpg'"),
    ("very-secret", "DATABASE_URL is not a valid database URL")])
def test_startup_problems_are_clear_and_never_show_the_password(url, expected):
    result = start(DATABASE_URL=url)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert expected in output
    assert "very-secret" not in output and "Traceback" not in output


def test_invalid_pool_size_is_explained():
    result = start(DATABASE_URL="postgresql://u:p@127.0.0.1:1/x", DB_POOL_SIZE="many")
    assert result.returncode != 0 and "DB_POOL_SIZE must be a whole number" in result.stderr


def test_init_waits_for_a_database_that_is_still_starting(monkeypatch, capsys):
    from sqlalchemy.exc import OperationalError

    class Starting:
        url = database.make_url("postgresql://u:very-secret@db/lanlens")
        attempts = 0

        def connect(self):
            self.attempts += 1
            if self.attempts < 3:
                raise OperationalError("select 1", {}, ConnectionError("starting"))
            return memoryview(b"")  # any context manager
    bind = Starting()
    init_db.wait_for_database(bind, timeout=5, interval=0)
    assert bind.attempts == 3
    assert "very-secret" not in capsys.readouterr().out


def test_device_views_stay_unique(empty_engine, monkeypatch):
    Base.metadata.create_all(empty_engine)
    migrate(empty_engine, monkeypatch)
    with sessionmaker(bind=empty_engine)() as db:
        user, device = User(username="u", password_hash="x"), Device(mac_address="02:00:00:00:00:02")
        db.add_all([user, device])
        db.flush()
        db.add(DeviceView(user_id=user.id, device_id=device.id))
        db.commit()
        db.add(DeviceView(user_id=user.id, device_id=device.id))
        with pytest.raises(Exception, match="(?i)unique|duplicate"):
            db.commit()
