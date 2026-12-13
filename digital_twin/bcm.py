"""
bcm.py

Body Control Module for the SecureEV digital twin.

Ownership:
    - doors_locked
    - doors_open (last successfully commanded state; not physical readback)

The BCM simulates vehicle body-access functions such as
locking, unlocking, opening and closing the doors.
"""

from __future__ import annotations

from digital_twin.base_ecu import BaseECU


class BCM(BaseECU):

    def __init__(self, vehicle_state, carla_bridge=None):

        super().__init__(
            ecu_id="BCM",
            vehicle_state=vehicle_state,
        )
        self.carla_bridge = carla_bridge
        self.last_carla_door_action = {
            "door": "FL", "action": "not_attempted", "supported": None,
            "succeeded": None, "type_id": None,
            "commanded_open_state": None, "native_call_attempted": False,
            "already_in_requested_state": False,
        }

    # ---------------------------------------------------------
    # ECU update
    # ---------------------------------------------------------

    def update(self) -> None:
        """
        Maintain BCM-related state.

        At this stage the BCM does not need a continuous
        physical calculation. Its state changes through
        explicit commands.
        """

        if not self.is_online():
            return

        # Door state changes only after a successful door command.  CARLA's
        # public API path does not provide independent physical readback.

    # ---------------------------------------------------------
    # Door commands
    # ---------------------------------------------------------

    def lock_doors(self) -> dict:

        if not self.is_online():
            raise RuntimeError(
                "BCM is offline. Door lock command rejected."
            )

        self.vehicle_state.doors_locked = True
        return self._set_carla_front_left_door(False)

    def unlock_doors(self) -> dict:

        if not self.is_online():
            raise RuntimeError(
                "BCM is offline. Door unlock command rejected."
            )

        self.vehicle_state.doors_locked = False
        return self._set_carla_front_left_door(True)

    def _set_carla_front_left_door(self, opened: bool) -> dict:
        if self.carla_bridge is not None:
            action = getattr(self.carla_bridge, "set_front_left_door", None)
            if callable(action):
                self.last_carla_door_action = action(opened)
            else:
                self.last_carla_door_action = {
                    "door": "FL", "action": "unavailable", "supported": None,
                    "succeeded": False, "type_id": getattr(
                        getattr(self.carla_bridge, "vehicle", None), "type_id", None
                    ),
                    "commanded_open_state": None, "native_call_attempted": False,
                    "already_in_requested_state": False,
                    "reason": "CARLA bridge does not provide door control.",
                }
        else:
            self.last_carla_door_action = {
                "door": "FL", "action": "open" if opened else "close",
                "supported": None, "succeeded": False,
                "type_id": None, "commanded_open_state": None,
                "native_call_attempted": False,
                "already_in_requested_state": False,
                "reason": "CARLA bridge is unavailable.",
            }
        if self.last_carla_door_action.get("succeeded") is True:
            self.vehicle_state.doors_open = bool(opened)
        return dict(self.last_carla_door_action)

    def open_doors(self) -> None:

        if not self.is_online():
            raise RuntimeError(
                "BCM is offline. Door open command rejected."
            )

        if self.vehicle_state.doors_locked:
            raise RuntimeError(
                "Doors are locked. Unlock the vehicle first."
            )

        self.vehicle_state.doors_open = True

    def close_doors(self) -> None:

        if not self.is_online():
            raise RuntimeError(
                "BCM is offline. Door close command rejected."
            )

        self.vehicle_state.doors_open = False

    def consume_command(self, message: dict) -> dict:
        """Consume one BCM command envelope delivered on the local MQTT path."""
        if not isinstance(message, dict) or message.get("ecu") != "BCM":
            raise ValueError("BCM command envelope is invalid.")
        data = message.get("data")
        command = data.get("command") if isinstance(data, dict) else None
        if message.get("message_type") != "command" or command not in {"lock", "unlock"}:
            raise ValueError("BCM command must be lock or unlock.")
        if command == "unlock":
            door_action = self.unlock_doors()
        else:
            door_action = self.lock_doors()
        return {
            "message_id": message.get("message_id"),
            "command": command,
            "doors_locked": bool(self.vehicle_state.doors_locked),
            "doors_open": bool(self.vehicle_state.doors_open),
            "carla_door_action": door_action,
            "processed": True,
        }

    # ---------------------------------------------------------
    # Telemetry
    # ---------------------------------------------------------

    def telemetry(self) -> dict:

        data = super().telemetry()

        data.update({
            # This is commanded/logical state, not measured physical position.
            "doors_locked": self.vehicle_state.doors_locked,
            "doors_open": self.vehicle_state.doors_open,
            "doors_open_semantics": "last_successful_command",
            "carla_door": (
                self.carla_bridge.get_front_left_door_status()
                if self.carla_bridge is not None and callable(
                    getattr(self.carla_bridge, "get_front_left_door_status", None)
                )
                else {
                    "door": "FL",
                    "type_id": self.last_carla_door_action.get("type_id"),
                    "supported": self.last_carla_door_action.get("supported"),
                    "last_action": dict(self.last_carla_door_action),
                    "commanded_open_state": self.last_carla_door_action.get("commanded_open_state"),
                    "open_state": None,
                    "physical_readback_available": False,
                }
            ),
        })

        return data
