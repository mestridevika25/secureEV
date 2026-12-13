"""Simulate a tampered package in the local cloud update distribution stage."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Any


ATTACK_ID = "cloud_update"
DISPLAY_NAME = "Cloud Update"
DESCRIPTION = "Stages a tampered cloud-delivered update package in the local OTA simulator."
TARGET_ECU = "OTA"


@dataclass(frozen=True)
class AttackResult:
    attack_id: str
    status: str
    target: str
    message: str
    details: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "attack_id": self.attack_id,
            "status": self.status,
            "target": self.target,
            "message": self.message,
            "details": self.details,
        }


class CloudUpdateAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = TARGET_ECU
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        version = params.get("version", "9.9.9-tampered")
        if not isinstance(version, str) or not version.strip() or len(version) > 64:
            raise ValueError("version must be a non-empty string of at most 64 characters.")
        return {"version": version.strip()}

    @staticmethod
    def execute(context: Any, params: dict[str, Any], execution_id: str | None = None) -> AttackResult:
        runtime = context if hasattr(context, "ota") else None
        ota = runtime.ota if runtime is not None else context
        if runtime is None or ota is None or getattr(runtime, "bms", None) is None:
            raise RuntimeError("OTA Manager is unavailable; start the SecureEV runtime first.")
        normalized = CloudUpdateAttack.validate(params)
        version = normalized["version"]
        original_version = ota.vehicle_state.firmware_version
        from digital_twin.cloud_update_source import LocalCloudUpdateSource

        source = getattr(runtime, "cloud_update_source", None) or LocalCloudUpdateSource()
        vehicle = getattr(getattr(runtime, "bridge", None), "vehicle", None)
        distribution = source.distribute(
            ota, runtime.bms, version,
            execution_id=execution_id or "unmanaged-" + str(time.time_ns()),
            target_vehicle=str(getattr(vehicle, "id", "SecureEV")),
        )
        accepted = distribution["accepted"]
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed" if not accepted and ota.update_state == "rejected" else "failed",
            target=TARGET_ECU,
            message="Tampered cloud package reached the simulated OTA receiver and was rejected." if not accepted else "Unexpected update installation.",
            details={
                "distribution_stage": "cloud_campaign",
                "execution_id": distribution["execution_id"],
                "package_id": distribution["package_id"],
                "package_version": distribution["package_version"],
                "target_vehicle": distribution["target_vehicle"],
                "target_ecu": distribution["target_ecu"],
                "package_generated": distribution["package_generated"],
                "package_delivered": distribution["delivered"],
                "delivery_confirmed": distribution["delivery_confirmed"],
                "ota_received": distribution["ota_received"],
                "staged": distribution["staged"],
                "signature_validation_performed": distribution["signature_validation_performed"],
                "signature_valid": distribution["signature_valid"],
                "rejection_reason": distribution["rejection_reason"],
                "bms_received": distribution["bms_received"],
                "bms_rejection_recorded": distribution["bms_rejection_recorded"],
                "package_status": distribution["package_status"],
                "outcome": distribution["outcome"],
                "applied": distribution["applied"],
                "manifest_version": version,
                "package_hash": distribution["package_hash"],
                "started_at": distribution["started_at"],
                "completed_at": distribution["completed_at"],
                "firmware_before": original_version,
                "firmware_after": ota.vehicle_state.firmware_version,
                "last_error": ota.last_error,
                "receiver_state": distribution["receiver_state"],
                "ota_evidence": distribution["ota_evidence"],
                "bms_evidence": distribution["bms_evidence"],
            },
        )

