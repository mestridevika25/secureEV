from types import SimpleNamespace

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import pytest

from backend import main
from database.db import Base
from database.models import MaintenanceAuditRecord
from red_team.attack_manager import AttackExecutionManager
from red_team.attacks import maintenance_log_manipulation as attack_module
from red_team.maintenance_audit import DatabaseMaintenanceAuditAdapter
from red_team import maintenance_service
from red_team.maintenance_service import MaintenanceLogService


def test_maintenance_attack_catalogue_launch_status_history_and_unknown_id(monkeypatch):
    production_dependencies = main.service.attack_manager._attack_dependencies
    configured_service = production_dependencies["maintenance_log_manipulation"]["maintenance_service"]
    assert isinstance(configured_service, MaintenanceLogService)
    assert isinstance(configured_service.audit_adapter, DatabaseMaintenanceAuditAdapter)
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(maintenance_service, "SessionLocal", factory)
    monkeypatch.setattr("red_team.maintenance_audit.SessionLocal", factory)

    events = []
    manager = AttackExecutionManager(
        event_callback=events.append,
        attack_dependencies={
            "maintenance_log_manipulation": {
                "audit_adapter": DatabaseMaintenanceAuditAdapter()
            }
        },
    )
    monkeypatch.setattr(main.service, "runtime", SimpleNamespace(running=True))
    monkeypatch.setattr(main.service, "attack_manager", manager)

    catalogue = {entry["attack_id"] for entry in main.attack_catalogue()}
    assert "maintenance_log_manipulation" in catalogue
    started = main.start_attack_execution(
        "maintenance_log_manipulation",
        main.AttackExecutionRequest(parameters={"operation": "insert", "record_data": {
            "vehicle_id": "SEV-001", "service_date": "2026-03-01",
            "description": "Manipulated service", "odometer_km": 222.0,
            "status": "completed", "notes": "Injected through API",
        }}),
    )
    manager._futures[started["execution_id"]].result(timeout=2)
    status = main.attack_execution_status(started["execution_id"])
    assert status["status"] == "completed"
    assert status["result"]["details"]["operation"] == "insert"
    assert status["result"]["details"]["after"]["notes"] == "Injected through API"
    assert main.attack_execution_history(limit=50)[0]["execution_id"] == started["execution_id"]
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    with factory() as db:
        audit = db.scalar(select(MaintenanceAuditRecord))
        assert audit.record_id == status["result"]["details"]["record_id"]
        assert audit.operation == "insert"

    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        main.start_attack_execution(
            "unknown_attack", main.AttackExecutionRequest()
        )
    assert exc.value.status_code == 422

    with pytest.raises(HTTPException) as exc:
        main.start_attack_execution(
            "maintenance_log_manipulation",
            main.AttackExecutionRequest(parameters={"operation": "erase_all"}),
        )
    assert exc.value.status_code == 422

