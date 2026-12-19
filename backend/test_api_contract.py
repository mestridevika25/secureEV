"""Fast, dependency-light tests for the Person 2 application-layer contract."""

from __future__ import annotations

from backend.main import app
from database import db as database
from database.db import init_db
from database.models import (
    AttackRecord,
    RecoveryRecord,
    ResponseRecord,
    SecurityEventRecord,
    TelemetryRecord,
)


def test_person2_routes_are_present() -> None:
    paths = {route.path for route in app.routes}
    required = {
        "/health",
        "/snapshot",
        "/vehicle/state",
        "/vehicle/telemetry",
        "/ecus",
        "/security/alerts",
        "/security/status",
        "/security/protection-mode",
        "/attacks",
        "/responses",
        "/runtime/status",
        "/runtime/start",
        "/runtime/stop",
        "/runtime/recover",
        "/vehicle/control",
        "/vehicle/emergency-brake",
        "/vehicle/autonomous/start",
        "/vehicle/autonomous/stop",
        "/vehicle/autonomous/replan",
        "/attacks/launch",
        "/camera/frame.jpg",
        "/camera/mjpeg",
        "/reports/summary",
        "/reports/evaluation",
        "/reports/export.json",
        "/reports/export.csv",
        "/history/telemetry",
        "/history/security",
        "/history/attacks",
        "/history/responses",
        "/history/recovery",
        "/ws/live",
    }
    assert required.issubset(paths)


def test_database_tables_initialize() -> None:
    init_db()
    expected = {
        TelemetryRecord.__tablename__,
        SecurityEventRecord.__tablename__,
        AttackRecord.__tablename__,
        ResponseRecord.__tablename__,
        RecoveryRecord.__tablename__,
    }
    from database.db import Base

    assert expected.issubset(Base.metadata.tables.keys())


def test_database_initialization_adds_execution_id_to_existing_response_table(tmp_path, monkeypatch) -> None:
    from sqlalchemy import create_engine, inspect, text

    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE responses ("
                "id INTEGER PRIMARY KEY, recorded_at DATETIME, action VARCHAR(64), "
                "ecu VARCHAR(32), attack_type VARCHAR(96), severity VARCHAR(16), "
                "executed BOOLEAN, reason TEXT)"
            )
        )
    monkeypatch.setattr(database, "engine", engine)

    database.init_db()

    columns = {column["name"] for column in inspect(engine).get_columns("responses")}
    assert "execution_id" in columns
    engine.dispose()
