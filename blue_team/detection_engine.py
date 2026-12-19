"""Rule-based detection for evidence produced by controlled attack scenarios."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any


@dataclass(frozen=True)
class IDSFinding:
    """A detection linked to the execution and receiver evidence that triggered it."""

    execution_id: str
    attack_id: str
    attack_type: str
    ecu: str
    field: str
    severity: str
    reason: str
    evidence: dict[str, Any]
    message_id: str | None = None
    response_supported: bool = False

    @property
    def detected(self) -> bool:
        return True

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class DetectionEngine:
    """Detect known attack indicators from receiver-side execution evidence.

    This first IDS stage covers SecureEV's eight controlled demonstrations.
    It is intentionally evidence-driven: an attack label alone never creates
    a finding. It is not a general-purpose network IDS.
    """

    def inspect_attack_execution(
        self,
        execution_id: str,
        attack_id: str,
        result: dict[str, Any] | None,
    ) -> IDSFinding | None:
        if not isinstance(result, dict):
            return None
        details = result.get("details")
        if not isinstance(details, dict):
            return None

        rule = getattr(self, f"_detect_{attack_id}", None)
        if not callable(rule):
            return None
        evidence = rule(details)
        if evidence is None:
            return None

        (
            attack_type, ecu, field, severity, reason, response_supported,
            message_id, evidence_details,
        ) = evidence
        return IDSFinding(
            execution_id=execution_id,
            attack_id=attack_id,
            attack_type=attack_type,
            ecu=ecu,
            field=field,
            severity=severity,
            reason=reason,
            evidence=evidence_details if isinstance(evidence_details, dict) else {},
            message_id=message_id or execution_id,
            response_supported=response_supported,
        )

    @staticmethod
    def _detect_cloud_update(details: dict[str, Any]):
        if (
            details.get("delivery_confirmed") is True
            and details.get("signature_validation_performed") is True
            and details.get("signature_valid") is False
            and details.get("outcome") == "REJECTED"
            and details.get("firmware_before") == details.get("firmware_after")
        ):
            return (
                "tampered_cloud_update", "OTA", "firmware_package", "HIGH",
                "Tampered cloud package was detected and rejected before installation.",
                False, details.get("package_id"),
                {"signature_valid": False, "outcome": "REJECTED",
                 "firmware_unchanged": True},
            )
        return None

    @staticmethod
    def _detect_ecu_update_threat(details: dict[str, Any]):
        if details.get("package_integrity") != "tampered" or details.get("package_received") is not True:
            return None
        rejected = details.get("update_state") in {"rejected", "rejected_by_ota"} or details.get(
            "resulting_update_state"
        ) == "rejected_by_ota"
        return (
            "tampered_ecu_update", str(details.get("target_ecu") or "UNKNOWN"),
            "firmware_package", "HIGH",
            "Tampered ECU firmware package reached the receiver and was "
            + ("rejected." if rejected else "applied; receiver integrity protection failed."),
            not rejected, details.get("message_id"),
            {"package_integrity": "tampered", "package_received": True,
             "update_rejected": rejected,
             "firmware_before": details.get("firmware_before"),
             "firmware_after": details.get("firmware_after")},
        )

    @staticmethod
    def _detect_unlock_lock(details: dict[str, Any]):
        delivery = details.get("delivery")
        receiver = delivery.get("receiver_result") if isinstance(delivery, dict) else None
        if not (
            isinstance(delivery, dict)
            and delivery.get("published") is True
            and delivery.get("consumed") is True
            and isinstance(receiver, dict)
            and receiver.get("processed") is True
        ):
            return None
        return (
            "unauthorized_bcm_command", "BCM", "door_lock_state", "HIGH",
            "Unverified BCM lock command was consumed by the receiver.",
            True, receiver.get("message_id"),
            {"command": details.get("command"),
             "doors_locked_after": details.get("doors_locked_after"),
             "receiver_processed": True},
        )

    @staticmethod
    def _detect_dashcam_rear_camera(details: dict[str, Any]):
        if details.get("manipulation_applied") is not True:
            return None
        return (
            "camera_feed_manipulation", "CAM", "camera_frame", "HIGH",
            "Rear camera feed manipulation was confirmed by the frame processor.",
            False, None,
            {"mode": details.get("attack_mode"),
             "original_frame_id": details.get("original_frame_id"),
             "processed_frame_id": details.get("processed_frame_id"),
             "frame_available": details.get("frame_available")},
        )

    @staticmethod
    def _detect_geolocation_spoofing(details: dict[str, Any]):
        if details.get("consumed") is not True:
            return None
        reported = details.get("reported_coordinates")
        actual = details.get("actual_ground_truth_before")
        if not isinstance(reported, dict) or not isinstance(actual, dict):
            return None
        try:
            difference = math.sqrt(sum(
                (float(reported[axis]) - float(actual[axis])) ** 2
                for axis in ("x", "y", "z")
            ))
        except (KeyError, TypeError, ValueError):
            return None
        if not math.isfinite(difference) or difference <= 5.0:
            return None
        receiver = details.get("receiver_result")
        return (
            "gps_spoofing", "TCU", "reported_gps", "CRITICAL",
            "TCU consumed coordinates that differ from CARLA ground truth.",
            False, receiver.get("message_id") if isinstance(receiver, dict) else None,
            {"reported_coordinates": reported, "ground_truth": actual,
             "deviation": difference},
        )

    @staticmethod
    def _detect_vehicle_flag_charging(details: dict[str, Any]):
        receiver = details.get("receiver_result")
        if not isinstance(receiver, dict):
            return None
        before = details.get("vehicle_id_before")
        after = details.get("vehicle_id_after")
        mismatch = isinstance(after, str) and after and after != before
        if not (mismatch and details.get("consumed") is True):
            return None
        return (
            "charging_identity_spoofing", "CHG", "session_vehicle_id", "HIGH",
            "Charging session vehicle identity did not match the trusted session; altered session was consumed.",
            True, receiver.get("message_id"),
            {"vehicle_id_before": before, "vehicle_id_after": after,
             "receiver_consumed": True,
             "receiver_reason": receiver.get("reason")},
        )

    @staticmethod
    def _detect_self_driving_control(details: dict[str, Any]):
        control_result = details.get("control_result")
        if not isinstance(control_result, dict) or control_result.get("accepted") is not True:
            return None
        cleanup_succeeded = details.get("cleanup_succeeded") is True
        severity = "HIGH" if cleanup_succeeded else "CRITICAL"
        reason = "Unverified driving controls were accepted by the VCU."
        if not cleanup_succeeded:
            reason += " Control cleanup or autonomy restoration failed."
        return (
            "unauthorized_driving_control", "VCU", "vehicle_control", severity,
            reason, not cleanup_succeeded, None,
            {"injected_command": details.get("injected_command"),
             "control_profile": details.get("control_profile"),
             "control_ramp_steps_applied": details.get("control_ramp_steps_applied"),
             "cleanup_succeeded": cleanup_succeeded,
             "autonomy_restored": details.get("autonomy_restored")},
        )

    @staticmethod
    def _detect_maintenance_log_manipulation(details: dict[str, Any]):
        before = details.get("before")
        after = details.get("after")
        if before == after or (
            not isinstance(before, dict) and not isinstance(after, dict)
        ):
            return None
        return (
            "maintenance_record_tampering", "DB", "maintenance_record", "HIGH",
            "Maintenance record changed during a Red Team execution; review the persisted audit event.",
            False, None,
            {"operation": details.get("operation"),
             "record_id": details.get("record_id"),
             "audit_persisted": details.get("audit_persisted")},
        )
