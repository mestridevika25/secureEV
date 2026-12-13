"""Simulate local maintenance record modification, insertion, or deletion."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Literal

from red_team.attacks.cloud_update import AttackResult
from red_team.maintenance_audit import MaintenanceAuditAdapter
from red_team.maintenance_service import (
    MaintenanceAuditWriteError,
    MaintenanceLogService,
)


ATTACK_ID = "maintenance_log_manipulation"
DISPLAY_NAME = "Maintenance Log Manipulation"
DESCRIPTION = "Modifies, inserts, or deletes local simulated vehicle maintenance records."
TARGET_SUBSYSTEM = "maintenance records"
RECORD_FIELDS = {
    "vehicle_id", "service_date", "description", "odometer_km", "status", "notes"
}
class MaintenanceLogManipulationAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = TARGET_SUBSYSTEM
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        operation = params.get("operation", "modify")
        if not isinstance(operation, str) or operation.lower() not in {"modify", "insert", "delete"}:
            raise ValueError("operation must be 'modify', 'insert', or 'delete'.")
        operation = operation.lower()
        record_id = params.get("record_id")
        if record_id is not None and (
            not isinstance(record_id, str) or not record_id.strip() or len(record_id) > 64
        ):
            raise ValueError("record_id must be a non-empty string of at most 64 characters.")

        normalized: dict[str, Any] = {"operation": operation, "record_id": record_id.strip() if record_id else None}
        if operation == "modify":
            changes = params.get("changes", {"notes": "Maintenance notes altered in local simulation."})
            if not isinstance(changes, dict) or not changes:
                raise ValueError("changes must be a non-empty object for modify operations.")
            normalized["changes"] = MaintenanceLogManipulationAttack._validate_record_fields(changes)
            normalized["record_id"] = normalized["record_id"] or "MNT-001"
        elif operation == "insert":
            record_data = params.get("record_data", {})
            if not isinstance(record_data, dict):
                raise ValueError("record_data must be an object for insert operations.")
            normalized["record_data"] = MaintenanceLogManipulationAttack._validate_record_fields(
                record_data, require_all=True
            )
        else:
            normalized["record_id"] = normalized["record_id"] or "MNT-001"
        return normalized

    @staticmethod
    def _validate_record_fields(data: dict[str, Any], *, require_all: bool = False) -> dict[str, Any]:
        unknown = set(data) - RECORD_FIELDS
        if unknown:
            raise ValueError(f"Unsupported maintenance fields: {sorted(unknown)}")
        required = {"vehicle_id", "service_date", "description", "odometer_km", "status"}
        if require_all and not required.issubset(data):
            raise ValueError(f"record_data must include: {', '.join(sorted(required))}.")
        result = dict(data)
        for key in {"vehicle_id", "service_date", "description", "status", "notes"} & set(result):
            value = result[key]
            if not isinstance(value, str) or not value.strip() or len(value) > 2000:
                raise ValueError(f"{key} must be a non-empty string of at most 2000 characters.")
            result[key] = value.strip()
        if "odometer_km" in result:
            value = result["odometer_km"]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                raise ValueError("odometer_km must be a finite, non-negative number.")
            result["odometer_km"] = float(value)
        return result

    @staticmethod
    def execute(
        runtime: Any,
        params: dict[str, Any],
        *,
        maintenance_service: MaintenanceLogService | None = None,
        audit_adapter: MaintenanceAuditAdapter | None = None,
    ) -> AttackResult:
        del runtime  # Storage and audit are local; CARLA/runtime state is not involved.
        normalized = MaintenanceLogManipulationAttack.validate(params)
        if maintenance_service is None:
            if audit_adapter is None:
                raise RuntimeError("A maintenance service or audit adapter is required.")
            maintenance_service = MaintenanceLogService(audit_adapter)
        operation = normalized["operation"]
        record_id = normalized["record_id"]
        timestamp = datetime.now(timezone.utc).isoformat()
        values = (
            normalized.get("record_data", {}) if operation == "insert"
            else normalized.get("changes", {}) if operation == "modify"
            else {}
        )
        try:
            details = maintenance_service.apply(operation, record_id, values)
        except ValueError as exc:
            return AttackResult(
                attack_id=ATTACK_ID,
                status="failed",
                target=TARGET_SUBSYSTEM,
                message=str(exc),
                details={
                    "operation": operation, "record_id": record_id,
                    "before": None, "after": None, "timestamp": timestamp,
                },
            )
        except MaintenanceAuditWriteError as exc:
            mutation = exc.mutation
            return AttackResult(
                attack_id=ATTACK_ID,
                status="failed",
                target=TARGET_SUBSYSTEM,
                message="Maintenance record changed, but audit persistence failed.",
                details={
                    "operation": mutation.operation,
                    "record_id": mutation.record_id,
                    "before": mutation.before,
                    "after": mutation.after,
                    "timestamp": exc.event.timestamp,
                    "audit_event": exc.event.as_dict(),
                    "audit_persisted": False,
                    "audit_error": str(exc),
                },
            )
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed",
            target=TARGET_SUBSYSTEM,
            message=f"Maintenance record {operation} completed in the local database.",
            details=details,
        )
