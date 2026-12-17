#!/usr/bin/env python3
"""
Copy an existing LanLens SQLite database to an empty external database.

Usage (stop LanLens first, so no data is written during the copy):
    copy-database --source /data/lanlens.db --target "postgresql://user:password@host:5432/lanlens"

The source file is never changed. Everything is copied in one transaction:
after an error the target stays empty and the command can be repeated.
"""
import argparse
import os
import sqlite3
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
os.environ.setdefault("SECRET_KEY", "init-placeholder-32chars-do-not-use")

from sqlalchemy import Integer, String, create_engine, func, insert, inspect, select
from sqlalchemy.exc import DBAPIError

from backend.database import Base, DatabaseConfigurationError, create_external_engine, safe_location
import backend.models  # noqa: F401 — registers all models

BATCH = 500


class CopyError(RuntimeError):
    """Expected problem with a message for the administrator."""


def snapshot(source: str, directory: str) -> str:
    """Consistent copy, including changes still in the write-ahead log."""
    if not os.path.isfile(source):
        raise CopyError(f"Source database not found: {source}")
    target = os.path.join(directory, "snapshot.db")
    original = sqlite3.connect(f"{Path(source).resolve().as_uri()}?mode=ro", uri=True)
    try:
        copy = sqlite3.connect(target)
        try:
            original.backup(copy)
        finally:
            copy.close()
    except sqlite3.DatabaseError as error:
        raise CopyError(f"The source is not a readable SQLite database ({error}).") from None
    finally:
        original.close()
    return target


def check_source(connection) -> None:
    inspector = inspect(connection)
    tables = set(inspector.get_table_names())
    missing = []
    for table in Base.metadata.sorted_tables:
        if table.name not in tables:
            missing.append(table.name)
            continue
        columns = {column["name"] for column in inspector.get_columns(table.name)}
        missing += [f"{table.name}.{column.name}" for column in table.columns if column.name not in columns]
    if missing:
        raise CopyError("The source database was not upgraded to this LanLens version yet. Start this version once with "
                        "SQLite, then repeat the copy. Missing: " + ", ".join(missing[:10]))


def check_lengths(connection) -> None:
    """SQLite ignores VARCHAR lengths, PostgreSQL and MariaDB do not."""
    problems = []
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            length = column.type.length if isinstance(column.type, String) else None
            if length:
                count = connection.execute(select(func.count()).select_from(table).where(func.length(column) > length)).scalar()
                if count:
                    problems.append(f"{table.name}.{column.name} ({count} value(s) longer than {length} characters)")
    if problems:
        raise CopyError("These values do not fit into the target database. Shorten them in LanLens first: " + ", ".join(problems))


def reset_sequences(connection) -> None:
    """Continue numbering after the copied IDs. MariaDB/MySQL does this itself."""
    if connection.dialect.name != "postgresql":
        return
    for table in Base.metadata.sorted_tables:
        keys = list(table.primary_key.columns)
        if len(keys) != 1 or not isinstance(keys[0].type, Integer):
            continue
        sequence = connection.execute(select(func.pg_get_serial_sequence(table.name, keys[0].name))).scalar()
        if sequence:
            highest = connection.execute(select(func.max(keys[0]))).scalar()
            connection.execute(select(func.setval(sequence, highest or 1, highest is not None)))


def _copy_table(reader, writer, table, adjusted: Counter) -> int:
    """Copy one table after its parents.

    Old SQLite files can contain references to deleted rows, which other
    databases refuse. Optional references are cleared, other rows are skipped.
    """
    references = []
    for key in table.foreign_keys:
        target = key.column
        # A row may reference its own table, whose rows are not stored yet.
        connection = reader if target.table is table else writer
        references.append((key.parent, set(connection.execute(select(target)).scalars())))
    primary = list(table.primary_key.columns)
    query = select(table).order_by(*primary) if primary else select(table)
    count, batch = 0, []
    for row in reader.execute(query).mappings():
        # PostgreSQL cannot store NUL characters in text.
        values = {name: value.replace("\x00", "") if isinstance(value, str) else value for name, value in row.items()}
        keep = True
        for column, known in references:
            if values[column.name] is None or values[column.name] in known:
                continue
            if column.nullable:
                values[column.name] = None
                adjusted[(f"{table.name}.{column.name}", "cleared")] += 1
            else:
                keep = False
                adjusted[(f"{table.name}.{column.name}", "skipped")] += 1
                break
        if not keep:
            continue
        batch.append(values)
        count += 1
        if len(batch) >= BATCH:
            writer.execute(insert(table), batch)
            batch = []
    if batch:
        writer.execute(insert(table), batch)
    return count


def copy_database(source: str, target_engine, report=print) -> dict[str, int]:
    copied: dict[str, int] = {}
    adjusted: Counter = Counter()
    with tempfile.TemporaryDirectory(prefix="lanlens-copy-") as directory:
        source_engine = create_engine(f"sqlite:///{snapshot(source, directory)}")
        try:
            with source_engine.connect() as reader:
                check_source(reader)
                check_lengths(reader)
                Base.metadata.create_all(target_engine)
                with target_engine.begin() as writer:
                    occupied = [table.name for table in Base.metadata.sorted_tables
                                if writer.execute(select(func.count()).select_from(table)).scalar()]
                    if occupied:
                        raise CopyError("The target database is not empty. Use a new database. Tables with data: " + ", ".join(occupied[:10]))
                    for table in Base.metadata.sorted_tables:
                        copied[table.name] = _copy_table(reader, writer, table, adjusted)
                    for table in Base.metadata.sorted_tables:
                        stored = writer.execute(select(func.count()).select_from(table)).scalar()
                        if stored != copied[table.name]:
                            raise CopyError(f"Verification failed for {table.name}: expected {copied[table.name]} rows, found {stored}")
                    reset_sequences(writer)
        finally:
            source_engine.dispose()
    for (column, action), count in adjusted.items():
        report(f"Adjusted {column}: {count} reference(s) to deleted rows {action}")
    return copied


def main():
    parser = argparse.ArgumentParser(prog="copy-database", description="Copy a LanLens SQLite database to an empty external database")
    parser.add_argument("--source", default=os.environ.get("DB_PATH") or "/data/lanlens.db", help="SQLite file (default: %(default)s)")
    parser.add_argument("--target", default=os.environ.get("DATABASE_URL"),
                        help="Database URL (default: the DATABASE_URL environment variable, which keeps the password out of the process list)")
    args = parser.parse_args()
    if not args.target:
        sys.exit("ERROR: Set DATABASE_URL or pass --target.")
    try:
        target = create_external_engine(args.target)
        if target.dialect.name == "sqlite":
            sys.exit("ERROR: The target must be PostgreSQL, MariaDB or MySQL.")
        print(f"Copying {args.source} to {safe_location(target.url)}")
        copied = copy_database(args.source, target)
    except (CopyError, DatabaseConfigurationError) as error:
        sys.exit(f"ERROR: {error}")
    except DBAPIError as error:
        sys.exit(f"ERROR: The target database rejected the copy ({type(error.orig).__name__}). Nothing was stored.")
    for name, count in copied.items():
        if count:
            print(f"  {name}: {count}")
    print(f"Done. {sum(copied.values())} rows copied. Start LanLens with DATABASE_URL and the same /data volume or SECRET_KEY.")


if __name__ == "__main__":
    main()
