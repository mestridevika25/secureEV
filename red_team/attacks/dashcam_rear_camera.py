"""Simulate blackout or stale frames on the existing SecureEV camera feed."""

from __future__ import annotations

from typing import Any

from red_team.attacks.cloud_update import AttackResult


ATTACK_ID = "dashcam_rear_camera"
DISPLAY_NAME = "Dash Cam Rear Cam"
DESCRIPTION = "Manipulates the existing simulated camera feed with blackout or frozen-frame modes."
TARGET_CAMERA = "rear"
SUPPORTED_MODES = {"blackout", "frozen"}


class DashCamRearCameraAttack:
    attack_id = ATTACK_ID
    display_name = DISPLAY_NAME
    description = DESCRIPTION
    target = "CAM"
    uses_runtime_context = True

    @staticmethod
    def validate(params: dict[str, Any]) -> dict[str, str]:
        if not isinstance(params, dict):
            raise ValueError("Attack parameters must be an object.")
        mode = params.get("mode", "blackout")
        if not isinstance(mode, str) or mode.strip().lower() not in SUPPORTED_MODES:
            raise ValueError(f"mode must be one of: {', '.join(sorted(SUPPORTED_MODES))}.")
        return {"mode": mode.strip().lower()}

    @staticmethod
    def execute(runtime: Any, params: dict[str, Any]) -> AttackResult:
        if runtime is None or getattr(runtime, "camera", None) is None:
            raise RuntimeError("Camera Module is unavailable; start the SecureEV runtime first.")
        normalized = DashCamRearCameraAttack.validate(params)
        camera = runtime.camera
        bridge = getattr(runtime, "bridge", None)
        if bridge is None or bridge.camera is None or bridge.camera_view != TARGET_CAMERA:
            raise RuntimeError("Rear CARLA camera is unavailable; enable the rear camera before launching this attack.")
        mode = normalized["mode"]
        previous = camera.latest_processed_frame()
        if previous is None:
            raise RuntimeError("Rear camera is attached but no actual CARLA frame is available yet.")
        camera.set_feed_attack(mode)
        if mode == "frozen":
            processed = camera.wait_for_new_frame(previous.original_frame_id)
        else:
            processed = camera.latest_processed_frame()
        status = camera.attack_status()
        applied = bool(
            processed is not None
            and processed.mode == mode
            and (mode != "frozen" or processed.processed_frame_id != processed.original_frame_id)
        )
        return AttackResult(
            attack_id=ATTACK_ID,
            status="completed" if applied else "failed",
            target="CAM",
            message=(f"Manipulated rear camera frames using {mode} mode."
                     if applied else "Rear camera frame manipulation could not be verified."),
            details={
                "camera_id": TARGET_CAMERA,
                "attack_mode": mode,
                "feed_status": status["feed_status"],
                "frame_available": status["frame_available"],
                "frozen_frame_available": status["frozen_frame_available"],
                "manipulation_applied": applied,
                "original_frame_id": processed.original_frame_id if processed else None,
                "original_timestamp": processed.original_timestamp if processed else None,
                "processed_frame_id": processed.processed_frame_id if processed else None,
                "processed_timestamp": processed.processed_timestamp if processed else None,
            },
        )
