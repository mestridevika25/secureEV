"""
tcu.py

Telematics Control Unit for the SecureEV digital twin.

Responsibilities:
    - Maintain the vehicle's reported GPS position.
    - Read trusted physical position through CarlaBridge.
    - Keep reported GPS separate from CARLA ground truth.

Security relevance:
    Later, Red Team can manipulate reported_gps while
    CarlaBridge continues to provide trusted ground truth.
    Blue Team can compare the two values to detect spoofing.
"""

from __future__ import annotations

import time

from digital_twin.base_ecu import BaseECU


class TCU(BaseECU):

    def __init__(self, vehicle_state, carla_bridge):

        super().__init__(
            ecu_id="TCU",
            vehicle_state=vehicle_state,
        )

        if carla_bridge is None:
            raise ValueError(
                "carla_bridge cannot be None."
            )

        self.carla_bridge = carla_bridge

        self.gps_source = "CARLA"

        self._previous_update = time.time()

    # ---------------------------------------------------------
    # ECU update
    # ---------------------------------------------------------

    def update(self) -> None:

        if not self.is_online():
            return

        # A received non-CARLA report remains authoritative until another TCU
        # report is received; periodic ground-truth sampling must not erase it.
        if self.gps_source != "CARLA":
            return

        ground_truth = (
            self.carla_bridge.get_ground_truth_state()
        )

        location = ground_truth["location"]

        self.vehicle_state.reported_gps = {
            "x": round(float(location["x"]), 2),
            "y": round(float(location["y"]), 2),
            "z": round(float(location["z"]), 2),
            "source": self.gps_source,
            "timestamp": ground_truth["timestamp"],
        }

        self.vehicle_state.last_updated = (
            ground_truth["timestamp"]
        )

        self._previous_update = time.time()

    def consume_telemetry(self, message: dict) -> dict:
        """Apply reported GPS from a received TCU MQTT telemetry envelope."""
        if not isinstance(message, dict) or message.get("ecu") != "TCU":
            raise ValueError("TCU telemetry envelope is invalid.")
        data = message.get("data")
        gps = data.get("reported_gps") if isinstance(data, dict) else None
        if not isinstance(gps, dict) or any(axis not in gps for axis in ("x", "y", "z")):
            raise ValueError("TCU telemetry must contain reported_gps coordinates.")
        source = str(data.get("gps_source") or gps.get("source") or "UNKNOWN").upper()
        self.gps_source = source
        self.vehicle_state.reported_gps = {
            "x": float(gps["x"]), "y": float(gps["y"]), "z": float(gps["z"]),
            "source": source, "timestamp": message.get("timestamp", time.time()),
        }
        return {"message_id": message.get("message_id"), "reported_gps": dict(self.vehicle_state.reported_gps), "processed": True}

    # ---------------------------------------------------------
    # GPS source configuration
    # ---------------------------------------------------------

    def set_gps_source(self, source: str) -> None:

        source = source.strip().upper()

        if not source:
            raise ValueError(
                "GPS source cannot be empty."
            )

        self.gps_source = source

    # ---------------------------------------------------------
    # Telemetry
    # ---------------------------------------------------------

    def telemetry(self) -> dict:

        data = super().telemetry()

        data.update({
            "reported_gps": self.vehicle_state.reported_gps,
            "gps_source": self.gps_source,
        })

        return data
