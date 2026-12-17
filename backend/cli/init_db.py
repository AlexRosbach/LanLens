"""
Initialize the configured database — create all tables if they don't exist.
Called from entrypoint.sh on container startup.
"""
import os
import sys
import time

# Allow running directly: python backend/cli/init_db.py
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

# Set a dummy SECRET_KEY so config.py doesn't exit
os.environ.setdefault("SECRET_KEY", "init-placeholder-32chars-do-not-use")

from sqlalchemy.exc import DBAPIError

try:
    from backend.database import Base, IS_SQLITE, engine, safe_location
except Exception as error:
    if type(error).__name__ != "DatabaseConfigurationError":
        raise
    sys.exit(f"ERROR: {error}")
import backend.models  # noqa: F401 — registers all models


def wait_for_database(bind, timeout: float, interval: float = 2) -> None:
    """A database container often needs longer to start than LanLens."""
    deadline = time.monotonic() + timeout
    announced = False
    while True:
        try:
            with bind.connect():
                return
        except DBAPIError as error:
            if time.monotonic() >= deadline:
                # Driver messages may repeat connection details; report the kind only.
                raise SystemExit(
                    f"ERROR: Database not reachable: {safe_location(bind.url)} ({type(error.orig).__name__}). "
                    "Check host, port, database name, user and password in DATABASE_URL.") from None
            if not announced:
                print(f"Waiting for database: {safe_location(bind.url)}")
                announced = True
            time.sleep(interval)


def init():
    if not IS_SQLITE:
        wait_for_database(engine, float(os.environ.get("DB_CONNECT_TIMEOUT_SECONDS", "60")))
    Base.metadata.create_all(bind=engine)
    print("Database initialized.")


if __name__ == "__main__":
    init()
