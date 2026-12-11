"""Local-only cloud campaign source and package distributor."""

from __future__ import annotations

import hashlib
import time
from typing import Any
from uuid import uuid4


class LocalCloudUpdateSource:
    """Create and distribute synthetic packages without external services."""

    def create_package(self, version: str) -> bytes:
        return f"SecureEV simulated tampered cloud package for {version}".encode("utf-8")

    def distribute(self, ota: Any, receiver: Any, version: str, execution_id: str,
                   target_vehicle: str = "SecureEV") -> dict[str, Any]:
        started_at = time.time()
        package_id = str(uuid4())
        package = self.create_package(version)
        package_hash = hashlib.sha256(package).hexdigest()
        ota_result = ota.receive_cloud_package(
            package_id=package_id, version=version, package_data=package,
            signature_valid=False,
        )
        if ota_result["package_hash"] != package_hash:
            raise RuntimeError("OTA package hash does not match the generated package.")
        receiver_state = receiver.receive_cloud_update(
            package_id=package_id, version=version, package_data=package,
            ota_result=ota_result,
        )
        ota.record_ecu_update(receiver.ecu_id, receiver_state)
        return {
            "execution_id": execution_id, "package_id": package_id,
            "package_version": version, "target_vehicle": target_vehicle,
            "target_ecu": ota.ecu_id, "ota_manager": ota.ecu_id,
            "package_hash": package_hash,
            "package_generated": True, "delivered": ota_result["delivered"],
            "delivery_confirmed": ota_result["delivered"],
            "ota_received": ota_result["received"], "staged": ota_result["staged"],
            "signature_validation_performed": ota_result["signature_validation_performed"],
            "signature_valid": ota_result["signature_valid"],
            "rejection_reason": ota_result["rejection_reason"],
            "bms_received": receiver_state["package_received"],
            "bms_rejection_recorded": receiver_state["resulting_update_state"] == "rejected_by_ota",
            "package_status": ota_result["outcome"].lower(),
            "outcome": ota_result["outcome"], "accepted": ota_result["accepted"],
            "applied": ota_result["accepted"],
            "started_at": started_at,
            "completed_at": time.time(),
            "ota_evidence": ota_result, "bms_evidence": receiver_state,
            "receiver_state": receiver_state,
        }
