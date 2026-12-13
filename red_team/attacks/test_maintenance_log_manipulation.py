from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import pytest

from database.db import Base
from database.models import MaintenanceAuditRecord, MaintenanceRecord
from red_team.attacks import maintenance_log_manipulation as attack_module
from red_team.maintenance_audit import DatabaseMaintenanceAuditAdapter
from red_team import maintenance_service
from red_team.maintenance_service import MaintenanceLogService, MaintenanceMutation


def _session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _run(monkeypatch, parameters):
    factory = _session_factory()
    monkeypatch.setattr(maintenance_service, "SessionLocal", factory)
    monkeypatch.setattr(
        "red_team.maintenance_audit.SessionLocal", factory
    )
    result = attack_module.MaintenanceLogManipulationAttack.execute(
        object(), parameters, audit_adapter=DatabaseMaintenanceAuditAdapter()
    )
    return result, factory


def test_registry_and_modify_record_audits_before_and_after(monkeypatch):
    from red_team.attack_manager import ATTACK_REGISTRY

    assert ATTACK_REGISTRY["maintenance_log_manipulation"] is attack_module.MaintenanceLogManipulationAttack
    result, factory = _run(monkeypatch, {
        "operation": "modify", "record_id": "MNT-001",
        "changes": {"notes": "Altered by simulated attack"},
    })

    assert result.status == "completed"
    assert result.attack_id == "maintenance_log_manipulation"
    assert result.target == "maintenance records"
    assert result.details["operation"] == "modify"
    assert result.details["record_id"] == "MNT-001"
    assert result.details["before"]["notes"] == "Routine scheduled service"
    assert result.details["after"]["notes"] == "Altered by simulated attack"
    assert result.details["timestamp"]
    with factory() as db:
        audit = db.scalar(select(MaintenanceAuditRecord))
        record = db.get(MaintenanceRecord, "MNT-001")
        assert audit.operation == "modify"
        assert audit.before_record["notes"] == "Routine scheduled service"
        assert audit.after_record["notes"] == "Altered by simulated attack"
        assert record.notes == "Altered by simulated attack"


def test_insert_and_delete_are_observable_and_audited(monkeypatch):
    result, factory = _run(monkeypatch, {
        "operation": "insert",
        "record_id": "MNT-TAMPERED",
        "record_data": {
            "vehicle_id": "SEV-ALTERED", "service_date": "2026-01-01",
            "description": "Unrecorded replacement", "odometer_km": 1,
            "status": "completed",
        },
    })
    assert result.status == "completed"
    assert result.details["before"] is None
    assert result.details["after"]["record_id"] == "MNT-TAMPERED"
    assert result.details["audit_event"]["operation"] == "insert"
    with factory() as db:
        assert db.get(MaintenanceRecord, "MNT-TAMPERED") is not None
        assert db.scalar(select(MaintenanceAuditRecord)).after_record["vehicle_id"] == "SEV-ALTERED"

    result, factory = _run(monkeypatch, {"operation": "delete", "record_id": "MNT-002"})
    assert result.status == "completed"
    assert result.details["before"]["record_id"] == "MNT-002"
    assert result.details["after"] is None
    with factory() as db:
        assert db.get(MaintenanceRecord, "MNT-002") is None
        audit = db.scalar(select(MaintenanceAuditRecord))
        assert audit.operation == "delete"
        assert audit.before_record["record_id"] == "MNT-002"
        assert audit.after_record is None


def test_invalid_and_missing_record_operations_return_failed_results(monkeypatch):
    factory = _session_factory()
    monkeypatch.setattr(maintenance_service, "SessionLocal", factory)
    adapter = DatabaseMaintenanceAuditAdapter()

    with pytest.raises(ValueError):
        attack_module.MaintenanceLogManipulationAttack.execute(
            object(), {"operation": "delete; drop"}, audit_adapter=adapter
        )

    monkeypatch.setattr("red_team.maintenance_audit.SessionLocal", factory)
    result = attack_module.MaintenanceLogManipulationAttack.execute(
        object(), {"operation": "delete", "record_id": "missing"}, audit_adapter=adapter
    )
    assert result.status == "failed"
    assert result.details["operation"] == "delete"
    assert result.details["record_id"] == "missing"


def test_service_uses_replaceable_record_store_and_audit_adapter():
    events = []

    class AlternateRecordStore:
        def mutate(self, operation, record_id, values):
            before = {"record_id": record_id, "notes": "before"}
            after = {"record_id": record_id, "notes": values["notes"]}
            return MaintenanceMutation(operation, record_id, before, after)

    class AlternateAuditAdapter:
        def record_event(self, event):
            events.append(event)

    result = MaintenanceLogService(
        AlternateAuditAdapter(), AlternateRecordStore()
    ).apply("modify", "MNT-EXTENSION", {"notes": "after"})

    assert result["before"]["notes"] == "before"
    assert result["after"]["notes"] == "after"
    assert result["audit_event"]["operation"] == "modify"
    assert len(events) == 1


def test_audit_adapter_failure_is_not_reported_as_completed():
    class ExistingRecordStore:
        def mutate(self, operation, record_id, values):
            return MaintenanceMutation(
                operation, record_id, {"notes": "before"}, {"notes": values["notes"]}
            )

    class FailingAuditAdapter:
        def record_event(self, _event):
            raise RuntimeError("audit sink unavailable")

    result = attack_module.MaintenanceLogManipulationAttack.execute(
        object(),
        {"operation": "modify", "record_id": "MNT-FAIL", "changes": {"notes": "after"}},
        maintenance_service=MaintenanceLogService(FailingAuditAdapter(), ExistingRecordStore()),
    )
    assert result.status == "failed"
    assert result.details["audit_persisted"] is False
    assert result.details["audit_event"]["timestamp"]

