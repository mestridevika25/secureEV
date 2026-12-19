"""Simulate a forged vehicle flag in a local charging session report."""

from __future__ import annotations

from typing import Any

from network.message_schema import create_message
from network.mqtt_config import CHARGING_TELEMETRY, VEHICLE_ID
from red_team.attacks.cloud_update import AttackResult


ATTACK_ID = "vehicle_flag_charging"
DISPLAY_NAME = "Vehicle Flag Through Charging"
DESCRIPTION = "Alters a simulated charging-session identity and vehicle flag over local MQTT."
TARGET_ECU = "CHG"


class VehicleFlagChargingAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = TARGET_ECU
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, str]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        defaults = {
            "session_id": "CHG-SESSION-SIM-001",
            "vehicle_id": "SEV-ALTERED-999",
            "vehicle_flag": "FLAGGED",
        }
        normalized = {}
        for key, default in defaults.items():
            value = params.get(key, default)
            if not isinstance(value, str) or not value.strip() or len(value) > 96:
                raise ValueError(f"{key} must be a non-empty string of at most 96 characters.")
            normalized[key] = value.strip()
        if normalized["vehicle_id"] == VEHICLE_ID:
            raise ValueError("vehicle_id must differ from the configured vehicle ID to demonstrate identity manipulation.")
        if normalized["vehicle_flag"].upper() == "NORMAL":
            raise ValueError("vehicle_flag must represent an altered status, not NORMAL.")
        return normalized

    @staticmethod
    def execute(
        runtime: Any,
        params: dict[str, Any],
        execution_id: str | None = None,
    ) -> AttackResult:
        if runtime is None or getattr(runtime, "charging", None) is None:
            raise RuntimeError("Charging Controller is unavailable; start the SecureEV runtime first.")
        publisher = getattr(runtime, "publisher", None)
        if publisher is None:
            raise RuntimeError("Local MQTT publisher is unavailable; start the SecureEV runtime first.")

        normalized = VehicleFlagChargingAttack.validate(params)
        controller = runtime.charging
        before = controller.telemetry()
        session = dict(before)
        session.update({
            "charging_state": runtime.state.charging_state,
            "session_id": normalized["session_id"],
            "vehicle_id": normalized["vehicle_id"],
            "vehicle_flag": normalized["vehicle_flag"],
        })
        message = create_message(
            ecu="CHG",
            message_type="telemetry",
            data=session,
            sequence=1,
            vehicle_id=VEHICLE_ID,
        )
        deliver = getattr(runtime, "publish_charging_session", None)
        if not callable(deliver):
            raise RuntimeError("Charging MQTT receiver path is unavailable.")
        receipt = deliver(message, execution_id=execution_id)
        published = bool(receipt.get("published"))
        after = controller.telemetry()
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed" if published else "failed",
            target=TARGET_ECU,
            message=(
                "Charging MQTT session message was consumed by the controller."
                if receipt.get("consumed")
                else "Charging session was published but rejected by the controller."
                if published
                else "Charging session message was not published."
            ),
            details={
                "session_id": normalized["session_id"],
                "execution_id": execution_id,
                "manipulated_field": "vehicle_id",
                "vehicle_id_before": before.get("session_vehicle_id") or VEHICLE_ID,
                "vehicle_id_after": normalized["vehicle_id"],
                "vehicle_flag": after["vehicle_flag"],
                "session_status": after["session_status"],
                "charging_state": after["charging_state"],
                "mqtt_topic": CHARGING_TELEMETRY,
                "published": bool(published),
                "consumed": bool(receipt.get("consumed")),
                "receiver_result": receipt.get("receiver_result"),
                "controller_before": before,
                "controller_after": after,
            },
        )
