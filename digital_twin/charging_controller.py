"""
charging_controller.py

Phase 3 — EV Charging Controller.

Owns:
    - charging_state
    - charge_port_locked
    - vehicle_disabled_flag

This module models the charging-session state machine. It does not directly
modify battery SOC; BMS remains the owner of battery_soc and consumes the
charging state/power information exposed by this controller.
"""

from __future__ import annotations

from digital_twin.base_ecu import BaseECU
from network.mqtt_config import VEHICLE_ID


class ChargingController(BaseECU):
    """Simulated EV charging controller."""

    VALID_STATES = {"idle", "charging", "fault"}

    def __init__(self, vehicle_state, charging_power_kw: float = 11.0):
        super().__init__(
            ecu_id="CHG",
            vehicle_state=vehicle_state,
        )

        if charging_power_kw <= 0:
            raise ValueError("charging_power_kw must be greater than zero.")

        self.charging_power_kw = float(charging_power_kw)
        self.charger_connected = False
        self.fault_reason = None
        self.last_command = "initialized"
        self.active_session_id = None
        self.session_vehicle_id = None
        self.vehicle_flag = "NORMAL"
        self.session_status = "idle"

        self.vehicle_state.charging_state = "idle"
        self.vehicle_state.charge_port_locked = True
        self.vehicle_state.vehicle_disabled_flag = False

    def update(self) -> None:
        """Keep charging state internally consistent."""

        if not self.is_online():
            return

        state = self.vehicle_state.charging_state

        if state not in self.VALID_STATES:
            self.vehicle_state.charging_state = "fault"
            self.fault_reason = "Invalid charging state detected."
            return

        if state == "charging":
            if not self.charger_connected:
                self.vehicle_state.charging_state = "fault"
                self.fault_reason = "Charging was active without a charger."
            elif not self.vehicle_state.charge_port_locked:
                self.vehicle_state.charging_state = "fault"
                self.fault_reason = "Charging port became unlocked during charging."

    def connect_charger(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        if self.vehicle_state.vehicle_disabled_flag:
            raise RuntimeError("Vehicle is disabled. Charging connection rejected.")

        self.charger_connected = True
        self.vehicle_state.charge_port_locked = True
        self.vehicle_state.charging_state = "idle"
        self.fault_reason = None
        self.last_command = "charger_connected"

    def disconnect_charger(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.charging_state = "idle"
        self.charger_connected = False
        self.fault_reason = None
        self.last_command = "charger_disconnected"

    def lock_port(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.charge_port_locked = True
        self.last_command = "port_locked"

    def unlock_port(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        if self.vehicle_state.charging_state == "charging":
            raise RuntimeError("Cannot unlock the charge port while charging.")

        self.vehicle_state.charge_port_locked = False
        self.last_command = "port_unlocked"

    def start_charging(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        if self.vehicle_state.vehicle_disabled_flag:
            raise RuntimeError("Vehicle is disabled. Charging cannot start.")

        if self.vehicle_state.battery_soc >= 100.0:
            raise RuntimeError("Battery is already full.")

        if self.vehicle_state.charging_state == "fault":
            raise RuntimeError("Charging Controller is in FAULT state.")

        if not self.charger_connected:
            raise RuntimeError("No charger is connected.")

        if not self.vehicle_state.charge_port_locked:
            raise RuntimeError("Charge port must be locked before charging.")

        self.vehicle_state.charging_state = "charging"
        self.fault_reason = None
        self.last_command = "charging_started"

    def stop_charging(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.charging_state = "idle"
        self.last_command = "charging_stopped"

    def set_fault(self, reason: str = "Charging fault") -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.charging_state = "fault"
        self.fault_reason = str(reason)
        self.last_command = "fault_set"

    def clear_fault(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.charging_state = "idle"
        self.fault_reason = None
        self.last_command = "fault_cleared"

    def disable_vehicle(self, reason: str = "Vehicle disabled") -> None:
        """Place the vehicle into an immobilized safety state."""
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.vehicle_disabled_flag = True
        self.vehicle_state.charging_state = "idle"
        self.last_command = f"vehicle_disabled: {reason}"

    def enable_vehicle(self) -> None:
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")

        self.vehicle_state.vehicle_disabled_flag = False
        self.last_command = "vehicle_enabled"

    def apply_session_vehicle_flag(
        self,
        session_id: str,
        vehicle_id: str,
        vehicle_flag: str,
    ) -> None:
        """Record the vehicle identity and flag reported for a local session."""
        if not self.is_online():
            raise RuntimeError("Charging Controller is offline.")
        if not session_id or not vehicle_id or not vehicle_flag:
            raise ValueError("Session ID, vehicle ID, and vehicle flag are required.")
        self.active_session_id = str(session_id)
        self.session_vehicle_id = str(vehicle_id)
        self.vehicle_flag = str(vehicle_flag)
        self.session_status = "flagged" if self.vehicle_flag.upper() != "NORMAL" else self.vehicle_state.charging_state
        self.last_command = "session_vehicle_flag_updated"

    def consume_session_telemetry(self, message: dict) -> dict:
        """Consume session identity and flag from the charging MQTT topic."""
        if not isinstance(message, dict) or message.get("ecu") != "CHG":
            raise ValueError("Charging telemetry envelope is invalid.")
        data = message.get("data")
        if not isinstance(data, dict):
            raise ValueError("Charging telemetry data must be an object.")
        session_id = data.get("session_id", data.get("active_session_id"))
        vehicle_id = data.get("vehicle_id", data.get("session_vehicle_id"))
        vehicle_flag = data.get("vehicle_flag")
        if not all(isinstance(value, str) and value.strip() for value in (session_id, vehicle_id, vehicle_flag)):
            return {"message_id": message.get("message_id"), "processed": False, "reason": "No complete session identity/flag in telemetry."}
        if vehicle_id != VEHICLE_ID:
            return {
                "message_id": message.get("message_id"),
                "processed": False,
                "detected": True,
                "attack_type": "charging_identity_spoofing",
                "reason": "Charging session vehicle ID does not match the configured vehicle.",
            }
        self.apply_session_vehicle_flag(session_id, vehicle_id, vehicle_flag)
        return {
            "message_id": message.get("message_id"), "processed": True,
            "session_id": self.active_session_id, "vehicle_id": self.session_vehicle_id,
            "vehicle_flag": self.vehicle_flag, "session_status": self.session_status,
        }

    def is_charging(self) -> bool:
        return (
            self.vehicle_state.charging_state == "charging"
            and self.charger_connected
        )

    def telemetry(self) -> dict:
        data = super().telemetry()
        data.update({
            "charging_state": self.vehicle_state.charging_state,
            "charger_connected": self.charger_connected,
            "charge_port_locked": self.vehicle_state.charge_port_locked,
            "charging_power_kw": self.charging_power_kw,
            "vehicle_disabled_flag": self.vehicle_state.vehicle_disabled_flag,
            "fault_reason": self.fault_reason,
            "last_command": self.last_command,
            "active_session_id": self.active_session_id,
            "session_vehicle_id": self.session_vehicle_id,
            "vehicle_flag": self.vehicle_flag,
            "session_status": self.session_status,
        })
        return data
