"""
base_ecu.py

Phase 2 — Base ECU abstraction.

Every simulated ECU inherits from BaseECU.

Design goals:
- Every ECU has a stable identifier.
- Every ECU shares the same VehicleState object.
- Every ECU has an ONLINE/OFFLINE state.
- Every ECU exposes telemetry.
- ECU-specific behavior is implemented in subclasses.
"""

from __future__ import annotations

import time
import hashlib
from abc import ABC, abstractmethod
from typing import Any, Dict


class BaseECU(ABC):
    """Base class for all SecureEV digital-twin ECUs."""

    VALID_STATUSES = {"ONLINE", "OFFLINE", "FAULT"}

    def __init__(self, ecu_id: str, vehicle_state):
        if not ecu_id:
            raise ValueError("ecu_id cannot be empty.")

        if vehicle_state is None:
            raise ValueError("vehicle_state cannot be None.")

        self.ecu_id = ecu_id
        self.vehicle_state = vehicle_state

        self.status = "ONLINE"
        self.last_update_time = time.time()
        self.update_count = 0
        self.firmware_version = str(vehicle_state.firmware_version)
        self.firmware_update_state = {
            "package_received": False,
            "update_processing_status": "idle",
            "target_ecu": ecu_id,
            "previous_firmware_version": self.firmware_version,
            "attempted_version": None,
            "resulting_update_state": "idle",
            "last_update_error": None,
        }

    def receive_firmware_update(
        self,
        *,
        version: str,
        package_data: bytes,
        package_integrity: str,
        ota_accepted: bool = True,
    ) -> dict[str, Any]:
        """Consume a simulated package and record this ECU's update result."""
        if not version or not version.strip():
            raise ValueError("Firmware version cannot be empty.")
        if not isinstance(package_data, (bytes, bytearray)) or not package_data:
            raise ValueError("package_data must be non-empty bytes.")
        before = self.firmware_version
        accepted = bool(ota_accepted and package_integrity == "valid")
        if not accepted:
            rejection_reason = (
                "Package integrity check failed."
                if package_integrity != "valid"
                else "OTA manager rejected the package."
            )
        else:
            rejection_reason = None
        result = {
            "package_received": True,
            "package_status": "received",
            "update_processing_status": "processed",
            "target_ecu": self.ecu_id,
            "previous_firmware_version": before,
            "attempted_version": version.strip(),
            "resulting_update_state": "applied" if accepted else "rejected_by_ota",
            "last_update_error": rejection_reason,
            "package_integrity": package_integrity,
            "package_size": len(package_data),
            "package_hash": hashlib.sha256(bytes(package_data)).hexdigest(),
            "firmware_version": version.strip() if accepted else before,
            "update_state": "applied" if accepted else "rejected",
        }
        if accepted:
            self.firmware_version = version.strip()
        self.firmware_update_state = result
        return dict(result)

    @abstractmethod
    def update(self) -> None:
        """
        Update ECU-owned fields.

        Each concrete ECU implements its own logic.
        """
        raise NotImplementedError

    def set_status(self, status: str) -> None:
        status = status.upper()

        if status not in self.VALID_STATUSES:
            raise ValueError(
                f"Invalid ECU status '{status}'. "
                f"Allowed: {sorted(self.VALID_STATUSES)}"
            )

        self.status = status

    def is_online(self) -> bool:
        return self.status == "ONLINE"

    def telemetry(self) -> Dict[str, Any]:
        """
        Base telemetry.

        Child ECUs should extend this dictionary with
        their ECU-specific measurements.
        """
        return {
            "ecu_id": self.ecu_id,
            "status": self.status,
            "timestamp": time.time(),
            "last_update_time": self.last_update_time,
            "update_count": self.update_count,
            "firmware_version": self.firmware_version,
            "firmware_update_state": dict(self.firmware_update_state),
        }

    def tick(self) -> Dict[str, Any]:
        """
        Execute one simulation tick.

        Returns telemetry after the update.
        """
        if not self.is_online():
            return self.telemetry()

        self.update()

        self.last_update_time = time.time()
        self.update_count += 1

        return self.telemetry()

    def __str__(self) -> str:
        return f"{self.ecu_id} [{self.status}]"
