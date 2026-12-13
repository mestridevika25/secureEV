"""Focused unit coverage for runtime MQTT receiver paths (loopback mocks)."""

from types import SimpleNamespace

from backend.runtime import SecureEVRuntime
from blue_team.response_engine import ResponseEngine
from blue_team.runtime_response import RuntimeResponseCoordinator
from digital_twin.bcm import BCM
from digital_twin.bms import BMS
from digital_twin.charging_controller import ChargingController
from digital_twin.ota_manager import OTAManager
from digital_twin.tcu import TCU
from digital_twin.vehicle_state import VehicleState
from network.message_schema import create_message
from network.mqtt_config import BCM_COMMAND, CHARGING_TELEMETRY, TCU_TELEMETRY


class LoopbackPublisher:
    """Mock broker that delivers published payloads to the runtime callback."""

    def __init__(self):
        self.runtime = None
        self.messages = []

    def publish(self, topic, message, qos=1):
        self.messages.append((topic, message, qos))
        self.runtime._on_telemetry_message(topic, message)
        return True


def make_runtime():
    runtime = SecureEVRuntime()
    state = VehicleState(battery_soc=80)
    runtime.state = state
    door_actions = []
    bridge = SimpleNamespace(
        vehicle=SimpleNamespace(type_id="vehicle.tesla.model3"),
        set_front_left_door=lambda opened: door_actions.append(opened) or {
            "door": "FL", "action": "unsupported", "supported": False,
            "succeeded": False, "type_id": "vehicle.tesla.model3",
        },
        get_front_left_door_status=lambda: {
            "door": "FL", "type_id": "vehicle.tesla.model3", "supported": False,
            "last_action": {"action": "unsupported", "supported": False, "succeeded": False},
            "open_state": None,
        },
    )
    runtime.bcm = BCM(state, bridge)
    runtime.bms = BMS(state)
    runtime.charging = ChargingController(state)
    runtime.ota = OTAManager(state)
    runtime.bridge = SimpleNamespace(
        vehicle=bridge.vehicle,
        set_front_left_door=bridge.set_front_left_door,
        get_front_left_door_status=bridge.get_front_left_door_status,
        get_ground_truth_state=lambda: {
            "location": {"x": 1.0, "y": 2.0, "z": 3.0},
            "speed_kmh": 0.0,
            "timestamp": 10.0,
        },
        get_autonomy_status=lambda: {"enabled": False, "mode": "MANUAL"},
    )
    runtime.tcu = TCU(state, runtime.bridge)
    publisher = LoopbackPublisher()
    publisher.runtime = runtime
    runtime.publisher = publisher
    return runtime, publisher


def test_bcm_command_is_published_received_and_applied_by_bcm():
    runtime, publisher = make_runtime()
    receipt = runtime.deliver_bcm_command("unlock")
    assert publisher.messages[0][0] == BCM_COMMAND
    assert receipt["published"] and receipt["consumed"]
    assert receipt["receiver_result"]["processed"] is True
    assert runtime.bcm.telemetry()["doors_locked"] is False
    assert receipt["receiver_result"]["carla_door_action"]["supported"] is False
    assert runtime.bcm.telemetry()["carla_door"]["open_state"] is None

    receipt = runtime.deliver_bcm_command("lock")
    assert receipt["receiver_result"]["carla_door_action"]["succeeded"] is False


def test_tcu_subscriber_applies_reported_gps_and_keeps_ground_truth_separate():
    runtime, publisher = make_runtime()
    message = create_message(
        ecu="TCU", message_type="telemetry",
        data={"reported_gps": {"x": 900.0, "y": -800.0, "z": 7.0}, "gps_source": "GNSS"},
        sequence=1,
    )
    receipt = runtime.publish_and_wait_for_receiver(TCU_TELEMETRY, message)
    runtime.tcu.update()
    assert receipt["consumed"] is True
    assert runtime.state.reported_gps["x"] == 900.0
    assert runtime.get_ground_truth()["location"]["x"] == 1.0
    assert publisher.messages[0][0] == TCU_TELEMETRY


def test_gps_spoof_triggers_existing_blue_team_response_path():
    events = []
    runtime, publisher = make_runtime()
    runtime.event_callback = events.append
    emergency_brakes = []
    runtime.vcu = SimpleNamespace(emergency_brake=lambda: emergency_brakes.append(True))
    runtime.bridge.emergency_stop = lambda: emergency_brakes.append("CARLA safe stop")
    runtime.response_engine = ResponseEngine(vcu=runtime.vcu)
    runtime.runtime_response = RuntimeResponseCoordinator(runtime.response_engine)

    message = create_message(
        ecu="TCU", message_type="telemetry",
        data={"reported_gps": {"x": 900.0, "y": -800.0, "z": 7.0}, "gps_source": "GNSS"},
        sequence=8,
    )
    assert publisher.publish(TCU_TELEMETRY, message, qos=1) is True

    finding = next(event for event in events if event.get("type") == "telemetry_finding")
    assert finding["detected"] is True
    assert finding["attack_type"] == "gps_spoofing"
    assert runtime.runtime_response.status()["detected_findings"] == 1
    actions = [event["action"] for event in events if event.get("type") == "response_action"]
    assert actions == ["isolate_ecu", "mark_untrusted", "emergency_brake"]
    # The active runtime latches the safe stop here; the simulation loop
    # applies it to CARLA on its next iteration.
    assert emergency_brakes == [True]
    assert runtime._safe_stop_latched is True


def test_charging_subscriber_applies_session_to_authoritative_controller():
    runtime, publisher = make_runtime()
    message = create_message(
        ecu="CHG", message_type="telemetry",
        data={"session_id": "session-7", "vehicle_id": "SEV-ALTERED-9", "vehicle_flag": "FLAGGED"},
        sequence=1,
    )
    receipt = runtime.publish_and_wait_for_receiver(CHARGING_TELEMETRY, message)
    assert receipt["consumed"] is True
    assert runtime.charging.telemetry()["active_session_id"] == "session-7"
    assert runtime.charging.telemetry()["session_vehicle_id"] == "SEV-ALTERED-9"
    assert runtime.charging.telemetry()["vehicle_flag"] == "FLAGGED"
    assert publisher.messages[0][0] == CHARGING_TELEMETRY
    assert runtime.get_runtime_status()["charging"]["session_vehicle_id"] == "SEV-ALTERED-9"
