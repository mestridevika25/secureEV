"""Expose the existing TCU MQTT GPS spoof as a dashboard attack module."""

from __future__ import annotations

import math
from typing import Any

from red_team.attacks.cloud_update import AttackResult


ATTACK_ID = "geolocation_spoofing"
DISPLAY_NAME = "Geolocation Spoofing"
DESCRIPTION = "Publishes false TCU coordinates over the existing local MQTT telemetry path."
TARGET_ECU = "TCU"
DEFAULT_COORDINATES = {"x": 99999.0, "y": -99999.0, "z": 10.0}


class GeolocationSpoofingAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = TARGET_ECU
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, float]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        coordinates: dict[str, float] = {}
        for axis, default in DEFAULT_COORDINATES.items():
            value = params.get(axis, default)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError(f"{axis} must be a finite number.")
            coordinates[axis] = float(value)
        return coordinates

    @staticmethod
    def execute(runtime: Any, params: dict[str, Any]) -> AttackResult:
        if runtime is None or getattr(runtime, "data_attacker", None) is None:
            raise RuntimeError("TCU telemetry attacker is unavailable; start the SecureEV runtime first.")
        coordinates = GeolocationSpoofingAttack.validate(params)
        ground_truth_before = runtime.get_ground_truth()
        actual_position_before = GeolocationSpoofingAttack._position(ground_truth_before)

        # Reuse DataSpoofingAttacker's established TCU message and MQTT topic.
        scenario = runtime.data_attacker.gps_spoofing(
            sequence=1,
            spoofed_location=coordinates,
        )
        deliver = getattr(runtime, "publish_gps_attack", None)
        if not callable(deliver):
            raise RuntimeError("TCU MQTT receiver path is unavailable.")
        receipt = deliver(scenario)
        ground_truth_after = runtime.get_ground_truth()
        actual_position_after = GeolocationSpoofingAttack._position(ground_truth_after)
        published = bool(receipt.get("published"))
        consumed = bool(receipt.get("consumed"))
        reported_after = dict(runtime.state.reported_gps) if getattr(runtime, "state", None) is not None else None
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed" if published and consumed else "failed",
            target=TARGET_ECU,
            message=(
                "TCU consumed spoofed coordinates from local MQTT telemetry."
                if published and consumed else "TCU MQTT delivery or consumption was not confirmed."
            ),
            details={
                "topic": scenario.topic,
                "reported_coordinates": coordinates,
                "actual_ground_truth": actual_position_before,
                "actual_ground_truth_before": actual_position_before,
                "actual_ground_truth_after": actual_position_after,
                "carla_position_unchanged_during_injection": (
                    actual_position_before == actual_position_after
                    if actual_position_before is not None and actual_position_after is not None
                    else None
                ),
                "carla_position_modified": False,
                "published": bool(published),
                "consumed": consumed,
                "receiver_result": receipt.get("receiver_result"),
                "reported_state_after": reported_after,
            },
        )

    @staticmethod
    def _position(ground_truth: Any) -> dict[str, float] | None:
        if not isinstance(ground_truth, dict) or not isinstance(ground_truth.get("location"), dict):
            return None
        location = ground_truth["location"]
        try:
            return {axis: float(location[axis]) for axis in ("x", "y", "z")}
        except (KeyError, TypeError, ValueError):
            return None
