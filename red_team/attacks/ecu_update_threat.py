"""Simulate a tampered firmware package at a receiving vehicle ECU."""

from __future__ import annotations

import hashlib
from typing import Any

from red_team.attacks.cloud_update import AttackResult


ATTACK_ID = "ecu_update_threat"
DISPLAY_NAME = "ECU Update Threat"
DESCRIPTION = "Manipulates firmware package metadata at a selected simulated ECU receiver."
DEFAULT_ECU = "VCU"
SUPPORTED_ECUS = {"VCU", "BMS", "BCM", "MCU", "TCU", "ACU"}


class ECUUpdateThreatAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = "ECU receiver"
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, str]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        target_ecu = params.get("target_ecu", DEFAULT_ECU)
        if not isinstance(target_ecu, str) or target_ecu.strip().upper() not in SUPPORTED_ECUS:
            raise ValueError(f"target_ecu must be one of: {', '.join(sorted(SUPPORTED_ECUS))}.")
        version = params.get("version", "9.9.9-ecu-threat")
        if not isinstance(version, str) or not version.strip() or len(version) > 64:
            raise ValueError("version must be a non-empty string of at most 64 characters.")
        return {"target_ecu": target_ecu.strip().upper(), "version": version.strip()}

    @staticmethod
    def execute(context: Any, params: dict[str, Any]) -> AttackResult:
        runtime = context if hasattr(context, "ota") else None
        ota = runtime.ota if runtime is not None else context
        if ota is None:
            raise RuntimeError("OTA Manager is unavailable; start the SecureEV runtime first.")
        normalized = ECUUpdateThreatAttack.validate(params)
        version = normalized["version"]
        # Package contents and manifest travel only through this local model.
        original_package = f"simulated ECU package for {normalized['target_ecu']}:{version}".encode("utf-8")
        received_package = original_package + b"\nreceiver-side manifest changed"
        package_hash = hashlib.sha256(received_package).hexdigest()
        manager = getattr(runtime, "manager", None) if runtime is not None else None
        if manager is not None:
            receiver = manager.ecus.get(normalized["target_ecu"])
            if receiver is None:
                raise RuntimeError(f"{normalized['target_ecu']} receiver is unavailable.")
            state = receiver.receive_firmware_update(
                version=version, package_data=received_package,
                package_integrity="tampered", ota_accepted=True,
            )
            ota.record_ecu_update(normalized["target_ecu"], state)
            before = state["previous_firmware_version"]
        else:
            before = ota.ecu_update_states.get(normalized["target_ecu"], {}).get(
                "firmware_version", ota.vehicle_state.firmware_version
            )
            state = ota.receive_ecu_update(
                ecu_id=normalized["target_ecu"], version=version,
                package_data=received_package, package_integrity="tampered",
            )
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed",
            target=normalized["target_ecu"],
            message=(
                f"Tampered update reached the {normalized['target_ecu']} receiver and was rejected."
                if state.get("update_state") == "rejected"
                else f"Tampered update changed the simulated {normalized['target_ecu']} receiver state."
            ),
            details={
                "update_stage": "ecu_receiver",
                "target_ecu": normalized["target_ecu"],
                "package_status": state["package_status"],
                "update_state": state.get("resulting_update_state", state.get("update_state")),
                "package_integrity": state["package_integrity"],
                "package_received": state.get("package_received", True),
                "update_processing_status": state.get("update_processing_status", "processed"),
                "last_update_error": state.get("last_update_error"),
                "package_hash": package_hash,
                "firmware_before": before,
                "firmware_after": state.get("firmware_version", state.get("attempted_version")),
            },
        )
