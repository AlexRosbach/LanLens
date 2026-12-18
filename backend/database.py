import importlib.util
import os

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, NoSuchModuleError
from sqlalchemy.orm import sessionmaker, DeclarativeBase


class DatabaseConfigurationError(RuntimeError):
    """Configuration problem; the message never contains credentials."""


def resolve_database_url(value: str) -> URL:
    """Use the drivers shipped with LanLens, whichever common spelling is configured."""
    try:
        url = make_url(value.strip())
    except (ArgumentError, ValueError):
        raise DatabaseConfigurationError(
            "DATABASE_URL is not a valid database URL. Example: postgresql://user:password@host:5432/lanlens") from None
    driver = url.drivername
    if driver in {"postgres", "postgresql"} or (
        driver == "postgresql+psycopg2" and importlib.util.find_spec("psycopg2") is None
    ):
        return url.set(drivername="postgresql+psycopg")
    if driver in {"mysql", "mariadb"}:
        return url.set(drivername=driver + "+pymysql")
    return url


def safe_location(url: URL) -> str:
    """Host and database only. Query options may contain secrets as well."""
    host = f"{url.host or 'local'}:{url.port}" if url.port else (url.host or "local")
    return f"{url.get_backend_name()} at {host}/{url.database or ''}"


def _pool_setting(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or not minimum <= int(raw) <= maximum:
        raise DatabaseConfigurationError(f"{name} must be a whole number from {minimum} to {maximum}")
    return int(raw)


def create_external_engine(value: str):
    url = resolve_database_url(value)
    options = {}
    if url.get_backend_name() in {"mysql", "mariadb"}:
        # Same isolation as PostgreSQL. With REPEATABLE READ, current MariaDB
        # versions reject parallel writes with error 1020 (snapshot isolation).
        options["isolation_level"] = "READ COMMITTED"
    try:
        return create_engine(
            url, pool_pre_ping=True, pool_recycle=1800,
            # The API handles up to 40 requests at a time, plus background jobs.
            pool_size=_pool_setting("DB_POOL_SIZE", 10, 1, 200),
            max_overflow=_pool_setting("DB_MAX_OVERFLOW", 40, 0, 200),
            **options,
        )
    except (ModuleNotFoundError, NoSuchModuleError):
        raise DatabaseConfigurationError(
            f"No driver is available for '{url.drivername}'. LanLens includes drivers for PostgreSQL, MariaDB and MySQL.") from None


# Support external database via DATABASE_URL env var (MariaDB/MySQL/PostgreSQL)
_DATABASE_URL = os.environ.get("DATABASE_URL")

if _DATABASE_URL:
    engine = create_external_engine(_DATABASE_URL)
    IS_SQLITE = False
    DB_PATH = None
else:
    # Default: SQLite
    DB_PATH = os.environ.get("DB_PATH", "/data/lanlens.db")
    _DATABASE_URL = f"sqlite:///{DB_PATH}"
    engine = create_engine(
        _DATABASE_URL,
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    IS_SQLITE = True

    # SQLite does not enforce foreign key constraints by default.
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
