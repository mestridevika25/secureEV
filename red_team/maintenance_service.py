"""Maintenance mutation service with replaceable record and audit adapters.

The production record store remains SQLite. Maintenance business flow depends
on the small ``MaintenanceRecordStore`` and ``MaintenanceAuditAdapter``
contracts, so an alternate audit sink can be supplied without changing the
attack module or mutation workflow.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol
from uuid import uuid4

from sqlalchemy import func, select

from database.db import SessionLocal
from database.models import MaintenanceRecord
from red_team.maintenance_audit import (
    MaintenanceAuditAdapter,
    MaintenanceAuditEvent,
)


MaintenanceOperation = Literal["modify", "insert", "delete"]

SEED_RECORDS = (
    {
        "record_id": "MNT-001", "vehicle_id": "SEV-001", "service_date": "2025-04-18",
        "description": "Annual inspection and brake fluid check", "odometer_km": 12000.0,
        "status": "completed", "notes": "Routine scheduled service",
    },
    {
        "record_id": "MNT-002", "vehicle_id": "SEV-001", "service_date": "2025-10-03",
        "description": "Tire rotation and battery coolant inspection", "odometer_km": 18500.0,
        "status": "completed", "notes": "No outstanding work recorded",
    },
)


@dataclass(frozen=True)
class MaintenanceMutation:
    operation: MaintenanceOperation
    record_id: str
    before: dict[str, Any] | None
    after: dict[str, Any] | None


class MaintenanceRecordStore(Protocol):
    def mutate(
        self,
        operation: MaintenanceOperation,
        record_id: str | None,
        values: dict[str, Any],
    ) -> MaintenanceMutation:
        """Apply one SQLite-style record mutation and return persisted values."""


class SQLiteMaintenanceRecordStore:
    """Persist maintenance records in the configured SQLite database."""

    @staticmethod
    def _record_dict(record: MaintenanceRecord) -> dict[str, Any]:
        return {
            "record_id": record.record_id,
            "vehicle_id": record.vehicle_id,
            "service_date": record.service_date,
            "description": record.description,
            "odometer_km": record.odometer_km,
            "status": record.status,
            "notes": record.notes,
        }

    def mutate(
        self,
        operation: MaintenanceOperation,
        record_id: str | None,
        values: dict[str, Any],
    ) -> MaintenanceMutation:
        with SessionLocal() as db:
            if (db.scalar(select(func.count()).select_from(MaintenanceRecord)) or 0) == 0:
                db.add_all(MaintenanceRecord(**row) for row in SEED_RECORDS)
                db.flush()

            if operation == "insert":
                new_id = record_id or f"MNT-{uuid4().hex[:10].upper()}"
                if db.get(MaintenanceRecord, new_id) is not None:
                    raise ValueError(f"Maintenance record already exists: {new_id}")
                after = {"record_id": new_id, **values}
                after.setdefault("notes", "")
                db.add(MaintenanceRecord(record_id=new_id, **values))
                before = None
                record_id = new_id
            else:
                if record_id is None:
                    raise ValueError("record_id is required for modify and delete operations.")
                record = db.get(MaintenanceRecord, record_id)
                if record is None:
                    raise ValueError(f"Maintenance record not found: {record_id}")
                before = self._record_dict(record)
                if operation == "modify":
                    for key, value in values.items():
                        setattr(record, key, value)
                    after = self._record_dict(record)
                else:
                    db.delete(record)
                    after = None
            db.commit()

        return MaintenanceMutation(operation, str(record_id), before, after)


class MaintenanceAuditWriteError(RuntimeError):
    def __init__(
        self,
        mutation: MaintenanceMutation,
        event: MaintenanceAuditEvent,
        cause: Exception,
    ) -> None:
        super().__init__(str(cause))
        self.mutation = mutation
        self.event = event


class MaintenanceLogService:
    """Coordinate a record mutation and its replaceable audit event sink."""

    def __init__(
        self,
        audit_adapter: MaintenanceAuditAdapter,
        record_store: MaintenanceRecordStore | None = None,
    ) -> None:
        if audit_adapter is None or not callable(getattr(audit_adapter, "record_event", None)):
            raise ValueError("A maintenance audit adapter with record_event(event) is required.")
        self.audit_adapter = audit_adapter
        self.record_store = record_store or SQLiteMaintenanceRecordStore()

    def apply(
        self,
        operation: MaintenanceOperation,
        record_id: str | None,
        values: dict[str, Any],
    ) -> dict[str, Any]:
        mutation = self.record_store.mutate(operation, record_id, values)
        event = MaintenanceAuditEvent.create(
            record_id=mutation.record_id,
            operation=mutation.operation,
            before_record=mutation.before,
            after_record=mutation.after,
        )
        try:
            self.audit_adapter.record_event(event)
        except Exception as exc:
            raise MaintenanceAuditWriteError(mutation, event, exc) from exc
        return {
            "operation": mutation.operation,
            "record_id": mutation.record_id,
            "before": mutation.before,
            "after": mutation.after,
            "timestamp": event.timestamp,
            "audit_event": event.as_dict(),
        }
