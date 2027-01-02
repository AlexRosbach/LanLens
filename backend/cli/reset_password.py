#!/usr/bin/env python3
"""
Reset the LanLens admin password directly in the configured database.
This bypasses the API entirely — works even if the app is down.

Usage:
    docker exec -it lanlens reset-password
    docker exec -it lanlens reset-password --password "newpassword"
"""
import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
os.environ.setdefault("SECRET_KEY", "init-placeholder-32chars-do-not-use")

from sqlalchemy import MetaData, Table, select, update
from sqlalchemy.exc import DBAPIError, NoSuchTableError

from backend.auth.password import PasswordTooLongError, hash_password, validate_password_length
from backend.database import DB_PATH, IS_SQLITE, engine


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def reset_password(new_password: str, bind=None):
    if len(new_password) < 8:
        fail("Password must be at least 8 characters.")
    try:
        validate_password_length(new_password)
    except PasswordTooLongError as exc:
        fail(str(exc))
    if bind is None:
        bind = engine
        if IS_SQLITE and not os.path.exists(DB_PATH):
            fail(f"Database not found at {DB_PATH}")
    try:
        with bind.begin() as connection:
            # Reflect the real table: an emergency reset must also work before
            # a pending migration has added newer columns.
            users = Table("users", MetaData(), autoload_with=connection)
            if connection.execute(select(users.c.id).where(users.c.username == "admin")).first() is None:
                fail("No admin user found in database.")
            values = {"password_hash": hash_password(new_password), "force_password_change": True}
            if {"role", "is_active", "auth_source"} <= set(users.c.keys()):
                # Emergency recovery also restores the local administrator account
                # if it was deactivated or demoted through user management.
                values.update({"role": "admin", "is_active": True, "auth_source": "local", "deactivated_at": None})
            connection.execute(update(users).where(users.c.username == "admin").values(**values))
    except NoSuchTableError:
        fail("The database contains no LanLens users table.")
    except DBAPIError as error:
        fail(f"Database access failed ({type(error.orig).__name__}).")
    print("Password reset successfully.")
    print("The admin user will be prompted to change it on next login.")


def main():
    parser = argparse.ArgumentParser(
        description="Reset the LanLens admin password",
        prog="reset-password",
    )
    parser.add_argument(
        "--password",
        help="New password (if not provided, will prompt interactively)",
        default=None,
    )
    args = parser.parse_args()

    if args.password:
        new_password = args.password
    else:
        print("Reset LanLens Admin Password")
        print("=" * 40)
        new_password = getpass.getpass("New password (min 8 chars): ")
        confirm = getpass.getpass("Confirm new password: ")
        if new_password != confirm:
            print("ERROR: Passwords do not match.", file=sys.stderr)
            sys.exit(1)

    reset_password(new_password)


if __name__ == "__main__":
    main()
