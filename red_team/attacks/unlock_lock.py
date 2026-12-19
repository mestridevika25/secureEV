"""Simulate injected door lock commands against the existing BCM."""

from __future__ import annotations

from typing import Any

from red_team.attacks.cloud_update import AttackResult


ATTACK_ID = "unlock_lock"
DISPLAY_NAME = "Unlock Lock"
DESCRIPTION = "Injects a simulated unauthorized lock or unlock command into the BCM."
TARGET_ECU = "BCM"


class UnlockLockAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = TARGET_ECU
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, str]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        action = params.get("action", "unlock")
        if not isinstance(action, str) or action.strip().lower() not in {"lock", "unlock"}:
            raise ValueError("action must be 'lock' or 'unlock'.")
        return {"action": action.strip().lower()}

    @staticmethod
    def execute(
        runtime: Any,
        params: dict[str, Any],
        execution_id: str | None = None,
    ) -> AttackResult:
        if runtime is None or getattr(runtime, "bcm", None) is None:
            raise RuntimeError("BCM is unavailable; start the SecureEV runtime first.")
        normalized = UnlockLockAttack.validate(params)
        bcm = runtime.bcm
        state = runtime.state
        before = bool(bcm.telemetry()["doors_locked"])
        deliver = getattr(runtime, "deliver_bcm_command", None)
        if not callable(deliver):
            raise RuntimeError("BCM MQTT command receiver is unavailable.")
        receipt = deliver(normalized["action"], execution_id=execution_id)
        after = bool(bcm.telemetry()["doors_locked"])
        receiver_result = receipt.get("receiver_result") or {}
        door_action = receiver_result.get("carla_door_action")
        successful = bool(receipt.get("published") and receipt.get("consumed"))
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed" if successful else "failed",
            target=TARGET_ECU,
            message=(f"BCM consumed the injected {normalized['action']} command."
                     if successful else "BCM command delivery or consumption was not confirmed."),
            details={
                "command": normalized["action"],
                "doors_locked_before": before,
                "doors_locked_after": after,
                "doors_open_after": bool(state.doors_open),
                "carla_door_action": door_action,
                "carla_door_supported": (
                    door_action.get("supported") if isinstance(door_action, dict) else None
                ),
                "carla_door_action_succeeded": (
                    door_action.get("succeeded") if isinstance(door_action, dict) else None
                ),
                "delivery": receipt,
            },
        )
