from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import pytest
from fastapi import HTTPException

from backend import main
from database.db import Base
from database.models import MaintenanceRecord
from red_team.attacks import maintenance_log_manipulation as attack_module
from red_team.maintenance_audit import DatabaseMaintenanceAuditAdapter
from red_team import maintenance_service


def test_maintenance_records_and_audit_are_read_back_from_fresh_sessions(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(maintenance_service, "SessionLocal", factory)
    monkeypatch.setattr("red_team.maintenance_audit.SessionLocal", factory)
    monkeypatch.setattr(main, "SessionLocal", factory)
    adapter = DatabaseMaintenanceAuditAdapter()

    insert = attack_module.MaintenanceLogManipulationAttack.execute(
        object(), {
            "operation": "insert", "record_id": "MNT-READBACK",
            "record_data": {
                "vehicle_id": "SEV-READBACK", "service_date": "2026-05-04",
                "description": "Independent retrieval check", "odometer_km": 321.5,
                "status": "completed", "notes": "Inserted record",
            },
        }, audit_adapter=adapter,
    )
    assert insert.status == "completed"
    record_id = insert.details["record_id"]

    # Use a newly created session after the attack's write transaction closed.
    with factory() as fresh_session:
        persisted = fresh_session.get(MaintenanceRecord, record_id)
        assert persisted is not None and persisted.notes == "Inserted record"
    listed = main.maintenance_records(limit=100)
    assert next(row for row in listed if row["record_id"] == record_id)["vehicle_id"] == "SEV-READBACK"
    assert main.maintenance_record(record_id)["description"] == "Independent retrieval check"

    modified = attack_module.MaintenanceLogManipulationAttack.execute(
        object(), {"operation": "modify", "record_id": record_id, "changes": {"notes": "Modified record"}},
        audit_adapter=adapter,
    )
    assert modified.status == "completed"
    assert main.maintenance_record(record_id)["notes"] == "Modified record"

    deleted = attack_module.MaintenanceLogManipulationAttack.execute(
        object(), {"operation": "delete", "record_id": record_id}, audit_adapter=adapter
    )
    assert deleted.status == "completed"
    assert all(row["record_id"] != record_id for row in main.maintenance_records(limit=100))
    with pytest.raises(HTTPException) as missing:
        main.maintenance_record(record_id)
    assert getattr(missing.value, "status_code", None) == 404

    events = main.maintenance_audit_events(record_id=record_id, limit=10)
    assert [event["operation"] for event in events] == ["delete", "modify", "insert"]
    assert events[0]["before_record"]["notes"] == "Modified record"
    assert events[0]["after_record"] is None
    assert events[1]["before_record"]["notes"] == "Inserted record"
    assert events[1]["after_record"]["notes"] == "Modified record"
    assert events[2]["before_record"] is None
    assert events[2]["after_record"]["record_id"] == record_id
    assert all(event["timestamp"] for event in events)
