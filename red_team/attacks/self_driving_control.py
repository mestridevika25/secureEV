"""Bounded control injection through the existing SecureEV VCU/CARLA path."""

from __future__ import annotations

import math
import time
from contextlib import nullcontext
from threading import Event
from typing import Any

from network.mqtt_config import VEHICLE_ID
from red_team.attacks.cloud_update import AttackResult


ATTACK_ID = "self_driving_control"
DISPLAY_NAME = "Self Driving Control"
DESCRIPTION = "Temporarily injects bounded driving controls through the existing VCU and CARLA bridge."
TARGET_ECU = "VCU"
MAX_DURATION_S = 2.0
MAX_THROTTLE = 0.25
MAX_BRAKE = 0.35
MAX_STEER = 0.35
CONTROL_RAMP_STEPS = 5
MAX_RAMP_DURATION_S = 0.3


class SelfDrivingControlAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = TARGET_ECU
    uses_runtime_context = True
    supports_cancellation = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, float]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        bounds = {
            "throttle": (0.12, 0.0, MAX_THROTTLE),
            "brake": (0.0, 0.0, MAX_BRAKE),
            "steer": (0.2, -MAX_STEER, MAX_STEER),
            "duration_s": (0.75, 0.1, MAX_DURATION_S),
        }
        normalized = {}
        for name, (default, minimum, maximum) in bounds.items():
            value = params.get(name, default)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number.")
            if not minimum <= value <= maximum:
                raise ValueError(f"{name} must be between {minimum} and {maximum}.")
            normalized[name] = float(value)
        if normalized["throttle"] > 0 and normalized["brake"] > 0:
            raise ValueError("throttle and brake cannot both be positive.")
        if not any(normalized[name] for name in ("throttle", "brake", "steer")):
            raise ValueError("At least one non-zero control value is required.")
        return normalized

    @staticmethod
    def execute(
        runtime: Any,
        params: dict[str, Any],
        *,
        cancel_event: Event | None = None,
    ) -> AttackResult:
        if runtime is None or getattr(runtime, "vcu", None) is None:
            raise RuntimeError("VCU is unavailable; start the SecureEV runtime first.")
        if getattr(runtime, "bridge", None) is None or runtime.bridge.vehicle is None:
            raise RuntimeError("CARLA vehicle is unavailable; start the SecureEV runtime first.")
        if getattr(runtime, "acu", None) is None:
            raise RuntimeError("ACU is unavailable; start the SecureEV runtime first.")

        control = SelfDrivingControlAttack.validate(params)
        cancel_event = cancel_event or Event()
        vcu = runtime.vcu
        bridge = runtime.bridge
        acu = runtime.acu
        was_autonomous = bool(acu.vehicle_state.autonomous_mode or bridge.autopilot_enabled)
        previous_target_speed = float(getattr(acu, "target_speed_kmh", 0.0) or runtime.autonomous_target_speed_kmh)
        ground_truth_before = runtime.get_ground_truth()
        started = time.monotonic()
        canceled = False
        control_applied = False
        applied_control_steps = 0
        control_error = None
        cleanup_errors: list[str] = []
        cleanup_warnings: list[str] = []
        cleanup_fallback_used = False
        autonomy_restored = not was_autonomous

        def apply_control(throttle: float, brake: float, steer: float) -> None:
            operation_lock = getattr(runtime, "_carla_operation_lock", None)
            with operation_lock if operation_lock is not None else nullcontext():
                vcu.apply_command(throttle=throttle, brake=brake, steer=steer)

        try:
            if cancel_event.is_set():
                canceled = True
            else:
                if was_autonomous:
                    runtime.set_manual_mode()
                try:
                    ramp_duration = min(
                        MAX_RAMP_DURATION_S,
                        control["duration_s"] * 0.4,
                    )
                    step_interval = ramp_duration / CONTROL_RAMP_STEPS
                    for step in range(1, CONTROL_RAMP_STEPS + 1):
                        if cancel_event.is_set():
                            canceled = True
                            break
                        scale = step / CONTROL_RAMP_STEPS
                        apply_control(
                            throttle=round(control["throttle"] * scale, 4),
                            brake=round(control["brake"] * scale, 4),
                            steer=round(control["steer"] * scale, 4),
                        )
                        control_applied = True
                        applied_control_steps += 1
                        if step < CONTROL_RAMP_STEPS and cancel_event.wait(step_interval):
                            canceled = True
                            break
                    if not canceled and control_applied:
                        canceled = cancel_event.wait(
                            max(0.0, control["duration_s"] - ramp_duration)
                        )
                except Exception as exc:
                    control_error = str(exc)
        except Exception as exc:
            control_error = str(exc)
        finally:
            # Always neutralize the VCU command. In manual mode, restoring an
            # earlier non-zero control would leave residual attack input active.
            try:
                apply_control(throttle=0.0, brake=0.0, steer=0.0)
            except Exception as exc:
                cleanup_warnings.append(f"VCU neutral command failed: {exc}")
                try:
                    operation_lock = getattr(runtime, "_carla_operation_lock", None)
                    with operation_lock if operation_lock is not None else nullcontext():
                        bridge.apply_control(throttle=0.0, brake=0.0, steer=0.0)
                        vcu.throttle = vcu.brake = vcu.steer = 0.0
                    cleanup_fallback_used = True
                except Exception as fallback_exc:
                    cleanup_errors.append(f"CARLA bridge neutral fallback failed: {fallback_exc}")

            if was_autonomous:
                restore_error = None
                for _attempt in range(2):
                    try:
                        runtime.set_autonomous_mode(previous_target_speed, replan=False)
                        restore_error = None
                        break
                    except Exception as exc:
                        restore_error = str(exc)
                autonomy_restored = bool(
                    restore_error is None
                    and acu.vehicle_state.autonomous_mode
                    and bridge.autopilot_enabled
                )
                if not autonomy_restored:
                    cleanup_errors.append(
                        f"Autonomous patrol restoration failed: {restore_error or 'mode state did not restore.'}"
                    )
            else:
                autonomy_restored = not bool(
                    acu.vehicle_state.autonomous_mode or bridge.autopilot_enabled
                )
                if not autonomy_restored:
                    cleanup_errors.append("Manual mode was not preserved after control injection.")

        elapsed = min(control["duration_s"], max(0.0, time.monotonic() - started))
        ground_truth_after = runtime.get_ground_truth()
        cleanup_error = "; ".join(cleanup_errors) or None
        outcome = "failed" if cleanup_error or control_error else "cancelled" if canceled else "completed"
        message = (
            f"Control injection {outcome}; control and driving mode cleanup completed."
            if cleanup_error is None and control_error is None
            else f"Control injection failed: {control_error or cleanup_error}"
        )
        return AttackResult(
            attack_id=ATTACK_ID,
            status=outcome,
            target=TARGET_ECU,
            message=message,
            details={
                "target_vehicle": str(getattr(bridge.vehicle, "id", VEHICLE_ID)),
                "injected_command": {
                    "throttle": control["throttle"],
                    "brake": control["brake"],
                    "steer": control["steer"],
                },
                "control_profile": "linear_ramp",
                "control_ramp_steps_applied": applied_control_steps,
                "control_ramp_steps_requested": CONTROL_RAMP_STEPS,
                "control_ramp_duration_s": round(
                    min(MAX_RAMP_DURATION_S, control["duration_s"] * 0.4), 3
                ),
                "control_result": {
                    "accepted": control_applied,
                    "reason": control_error,
                },
                "duration_s": control["duration_s"],
                "duration_actual_s": round(elapsed, 3),
                "control_applied": control_applied,
                "cleanup_succeeded": cleanup_error is None,
                "cleanup_fallback_used": cleanup_fallback_used,
                "cleanup_warning": "; ".join(cleanup_warnings) or None,
                "autonomy_restored": autonomy_restored,
                "ground_truth_before": ground_truth_before,
                "ground_truth_after": ground_truth_after,
                "previous_mode": "AUTONOMOUS" if was_autonomous else "MANUAL",
                "restored_mode": (
                    "AUTONOMOUS" if acu.vehicle_state.autonomous_mode and bridge.autopilot_enabled
                    else "MANUAL" if not acu.vehicle_state.autonomous_mode and not bridge.autopilot_enabled
                    else "PARTIAL"
                ),
                "cleanup_error": cleanup_error,
            },
        )
