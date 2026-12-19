"""Database configuration for the SecureEV application layer.

The default database is local SQLite so the project can be brought up quickly
without requiring a separate database server.  Set DATABASE_URL to a
PostgreSQL SQLAlchemy URL for the final deployment environment.
"""

from __future__ import annotations

import os
from typing import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./secureev.db")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Base class for SQLAlchemy models."""


def get_db() -> Generator[Session, None, None]:
    """Yield one short-lived database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create missing database tables."""
    from database import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    response_columns = {
        column["name"] for column in inspect(engine).get_columns("responses")
    }
    if "execution_id" not in response_columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE responses ADD COLUMN execution_id VARCHAR(64)")
            )

    _migrate_blockchain_anchors()


def _migrate_blockchain_anchors() -> None:
    columns = {
        column["name"]: column
        for column in inspect(engine).get_columns("blockchain_anchors")
    }
    if (
        {"source_type", "response_id"}.issubset(columns)
        and columns["security_event_id"]["nullable"]
    ):
        return

    if engine.dialect.name == "sqlite":
        _migrate_sqlite_blockchain_anchors(columns)
        return

    with engine.begin() as connection:
        if "source_type" not in columns:
            connection.execute(
                text(
                    "ALTER TABLE blockchain_anchors "
                    "ADD COLUMN source_type VARCHAR(24) NOT NULL "
                    "DEFAULT 'security_event'"
                )
            )
            connection.execute(
                text(
                    "ALTER TABLE blockchain_anchors "
                    "ALTER COLUMN source_type DROP DEFAULT"
                )
            )
        if "response_id" not in columns:
            connection.execute(
                text(
                    "ALTER TABLE blockchain_anchors "
                    "ADD COLUMN response_id INTEGER "
                    "REFERENCES responses(id)"
                )
            )
        if not columns["security_event_id"]["nullable"]:
            connection.execute(
                text(
                    "ALTER TABLE blockchain_anchors "
                    "ALTER COLUMN security_event_id DROP NOT NULL"
                )
            )


def _migrate_sqlite_blockchain_anchors(columns: dict[str, dict]) -> None:
    temporary_table = "blockchain_anchors_migration"
    if inspect(engine).has_table(temporary_table):
        raise RuntimeError(
            f"Cannot migrate blockchain anchors: {temporary_table} already exists."
        )

    with engine.begin() as connection:
        connection.exec_driver_sql(
            f"""
            CREATE TABLE {temporary_table} (
                id INTEGER NOT NULL PRIMARY KEY,
                event_id VARCHAR(64) NOT NULL,
                source_type VARCHAR(24) NOT NULL,
                security_event_id INTEGER,
                response_id INTEGER,
                event_digest VARCHAR(64) NOT NULL,
                status VARCHAR(24) NOT NULL,
                attempts INTEGER NOT NULL,
                transaction_hash VARCHAR(66),
                block_number INTEGER,
                last_error TEXT,
                created_at DATETIME NOT NULL,
                anchored_at DATETIME,
                next_attempt_at DATETIME NOT NULL,
                FOREIGN KEY(security_event_id) REFERENCES security_events (id),
                FOREIGN KEY(response_id) REFERENCES responses (id)
            )
            """
        )

        target_columns = (
            "id, event_id, source_type, security_event_id, response_id, "
            "event_digest, status, attempts, transaction_hash, block_number, "
            "last_error, created_at, anchored_at, next_attempt_at"
        )
        source_columns = (
            "id, event_id, "
            + (
                "source_type"
                if "source_type" in columns
                else (
                    "CASE WHEN response_id IS NOT NULL "
                    "THEN 'response' ELSE 'security_event' END"
                    if "response_id" in columns
                    else "'security_event'"
                )
            )
            + ", security_event_id, "
            + ("response_id" if "response_id" in columns else "NULL")
            + ", event_digest, status, attempts, transaction_hash, "
            "block_number, last_error, created_at, anchored_at, next_attempt_at"
        )
        connection.exec_driver_sql(
            f"INSERT INTO {temporary_table} ({target_columns}) "
            f"SELECT {source_columns} FROM blockchain_anchors"
        )
        connection.exec_driver_sql("DROP TABLE blockchain_anchors")
        connection.exec_driver_sql(
            f"ALTER TABLE {temporary_table} RENAME TO blockchain_anchors"
        )
        for column in (
            "source_type",
            "security_event_id",
            "response_id",
            "event_digest",
            "status",
            "created_at",
            "next_attempt_at",
        ):
            connection.exec_driver_sql(
                f"CREATE INDEX ix_blockchain_anchors_{column} "
                f"ON blockchain_anchors ({column})"
            )
        connection.exec_driver_sql(
            "CREATE UNIQUE INDEX ix_blockchain_anchors_event_id "
            "ON blockchain_anchors (event_id)"
        )
