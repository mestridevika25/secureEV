"""Focused unit coverage for runtime MQTT receiver paths (loopback mocks)."""

from types import SimpleNamespace

from backend.runtime import SecureEVRuntime
from blue_team.detection_engine import IDSFinding
from blue_team.response_engine import ResponseEngine
from blue_team.runtime_response import RuntimeResponseCoordinator
from digital_twin.bcm import BCM
from digital_twin.bms import BMS
from digital_twin.charging_controller import ChargingController
from digital_twin.ota_manager import OTAManager
from digital_twin.tcu import TCU
from digital_twin.vehicle_state import VehicleState
from network.message_schema import create_message
from network.mqtt_config import BCM_COMMAND, CHARGING_TELEMETRY, TCU_TELEMETRY, VEHICLE_ID
from red_team.attack_manager import AttackExecutionManager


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


def test_enforce_mode_rejects_spoofed_gps_before_tcu_state_changes():
    events = []
    runtime, _publisher = make_runtime()
    runtime.event_callback = events.append
    runtime.set_protection_mode("enforce")
    before = runtime.state.reported_gps
    message = create_message(
        ecu="TCU",
        message_type="telemetry",
        data={"reported_gps": {"x": 900.0, "y": -800.0, "z": 7.0}, "gps_source": "GNSS"},
        sequence=1,
    )

    receipt = runtime.publish_and_wait_for_receiver(TCU_TELEMETRY, message)

    assert receipt["published"] is True
    assert receipt["consumed"] is False
    assert receipt["receiver_result"]["mitigation_status"] == "blocked_by_ips"
    assert runtime.state.reported_gps == before
    assert any(event.get("type") == "ids_detection" for event in events)
    assert any(
        event.get("type") == "response_action"
        and event.get("action") == "reject_telemetry"
        for event in events
    )


def test_enforce_mode_still_accepts_ground_truth_consistent_gps():
    runtime, _publisher = make_runtime()
    runtime.set_protection_mode("enforce")
    message = create_message(
        ecu="TCU",
        message_type="telemetry",
        data={"reported_gps": {"x": 1.0, "y": 2.0, "z": 3.0}, "gps_source": "GNSS"},
        sequence=1,
    )

    receipt = runtime.publish_and_wait_for_receiver(TCU_TELEMETRY, message)

    assert receipt["consumed"] is True
    assert runtime.state.reported_gps["x"] == 1.0
    assert runtime.state.reported_gps["source"] == "GNSS"


def test_enforce_mode_rejects_unverified_bcm_command_before_state_changes():
    events = []
    runtime, _publisher = make_runtime()
    runtime.event_callback = events.append
    runtime.set_protection_mode("enforce")

    receipt = runtime.deliver_bcm_command("unlock")

    assert receipt["published"] is True
    assert receipt["consumed"] is False
    assert receipt["receiver_result"]["mitigation_status"] == "blocked_by_ips"
    assert runtime.bcm.telemetry()["doors_locked"] is True
    assert events[0]["type"] == "ids_detection"
    assert events[1]["action"] == "reject_command"


def test_enforce_mode_blocks_dashboard_scenario_before_attack_code_runs():
    events = []
    runtime, publisher = make_runtime()
    runtime.set_protection_mode("enforce")
    manager = AttackExecutionManager(event_callback=events.append)

    try:
        execution = manager.start("unlock_lock", {}, runtime)
    finally:
        manager._pool.shutdown(wait=True)

    assert execution["status"] == "blocked"
    assert execution["result"]["details"]["state_changed"] is False
    assert publisher.messages == []
    assert runtime.bcm.telemetry()["doors_locked"] is True
    assert any(event.get("type") == "ids_detection" for event in events)
    assert any(
        event.get("type") == "response_action"
        and event.get("action") == "block_attack"
        for event in events
    )


def test_enforce_mode_blocks_legacy_attack_entry_point():
    events = []
    runtime, publisher = make_runtime()
    runtime.event_callback = events.append
    runtime.set_protection_mode("enforce")
    runtime.running = True

    result = runtime.launch_attack("gps_spoofing")

    assert result["status"] == "blocked"
    assert result["defended"] is True
    assert result["state_changed"] is False
    assert publisher.messages == []
    assert [event["type"] for event in events] == [
        "ids_detection",
        "response_action",
    ]


def test_rejected_vcu_command_does_not_stop_trusted_vehicle():
    events = []
    runtime, _publisher = make_runtime()
    runtime.event_callback = events.append
    gateway_event = SimpleNamespace(
        action="BLOCK",
        reason="unexpected vehicle_id",
        ecu="VCU",
        topic="secureev/vcu/control",
        command="set_control",
        message_id="forged-control-1",
        sequence=7,
        checked_at=10.0,
    )

    runtime._on_security_event(gateway_event)

    assert runtime._safe_stop_latched is False
    assert events[-1]["action"] == "command_rejected"
    assert events[-1]["executed"] is True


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
    execution_id = "gps-demo-execution"
    receipt = runtime.publish_and_wait_for_receiver(
        TCU_TELEMETRY, message, execution_id=execution_id
    )
    assert receipt["published"] and receipt["consumed"]

    finding = next(event for event in events if event.get("type") == "telemetry_finding")
    assert finding["detected"] is True
    assert finding["attack_type"] == "gps_spoofing"
    assert finding["execution_id"] == execution_id
    assert finding["message_id"] == message["message_id"]
    assert runtime.runtime_response.status()["detected_findings"] == 1
    response_events = [event for event in events if event.get("type") == "response_action"]
    actions = [event["action"] for event in response_events]
    assert actions == ["isolate_ecu", "mark_untrusted", "emergency_brake"]
    assert all(event["execution_id"] == execution_id for event in response_events)
    assert all(event["message_id"] == message["message_id"] for event in response_events)
    # The active runtime latches the safe stop here; the simulation loop
    # applies it to CARLA on its next iteration.
    assert emergency_brakes == [True]
    assert runtime._safe_stop_latched is True


def test_charging_subscriber_rejects_spoofed_vehicle_identity():
    events = []
    runtime, publisher = make_runtime()
    runtime.event_callback = events.append
    message = create_message(
        ecu="CHG", message_type="telemetry",
        data={"session_id": "session-7", "vehicle_id": "SEV-ALTERED-9", "vehicle_flag": "FLAGGED"},
        sequence=1,
    )
    receipt = runtime.publish_and_wait_for_receiver(CHARGING_TELEMETRY, message)
    assert receipt["consumed"] is False
    assert receipt["receiver_result"]["detected"] is True
    assert runtime.charging.telemetry()["active_session_id"] is None
    assert runtime.charging.telemetry()["session_vehicle_id"] is None
    assert runtime.charging.telemetry()["vehicle_flag"] == "NORMAL"
    finding = next(event for event in events if event.get("type") == "ids_detection")
    assert finding["attack_type"] == "charging_identity_spoofing"
    assert finding["message_id"] == message["message_id"]
    assert publisher.messages[0][0] == CHARGING_TELEMETRY

    trusted = create_message(
        ecu="CHG", message_type="telemetry",
        data={"session_id": "session-8", "vehicle_id": VEHICLE_ID, "vehicle_flag": "NORMAL"},
        sequence=2,
    )
    trusted_receipt = runtime.publish_and_wait_for_receiver(CHARGING_TELEMETRY, trusted)
    assert trusted_receipt["consumed"] is True
    assert runtime.charging.telemetry()["session_vehicle_id"] == VEHICLE_ID


def test_charging_attack_alert_is_correlated_to_its_execution():
    events = []
    runtime, _publisher = make_runtime()
    runtime.event_callback = events.append
    manager = AttackExecutionManager()
    execution = manager.start("vehicle_flag_charging", {}, runtime)
    manager._futures[execution["execution_id"]].result(timeout=2)

    completed = manager.status(execution["execution_id"])
    finding = next(event for event in events if event.get("type") == "ids_detection")
    assert completed["status"] == "completed"
    assert finding["execution_id"] == completed["execution_id"]
    assert finding["message_id"] == completed["result"]["details"]["receiver_result"]["message_id"]
    assert finding["mitigation_status"] == "blocked_by_receiver"
    assert runtime.charging.telemetry()["vehicle_flag"] == "NORMAL"
    manager._pool.shutdown(wait=True)


def test_ids_response_is_correlated_and_quarantines_future_bcm_commands():
    events = []
    runtime, publisher = make_runtime()
    runtime.event_callback = events.append
    runtime.response_engine = ResponseEngine()
    runtime.runtime_response = RuntimeResponseCoordinator(runtime.response_engine)
    finding = IDSFinding(
        execution_id="bcm-demo-1",
        attack_id="unlock_lock",
        attack_type="unauthorized_bcm_command",
        ecu="BCM",
        field="door_lock_state",
        severity="HIGH",
        reason="Unverified BCM lock command was consumed by the receiver.",
        evidence={"command": "unlock"},
        message_id="bcm-demo-message",
        response_supported=True,
    )

    runtime.report_ids_finding(finding)

    ids_event = next(event for event in events if event["type"] == "ids_detection")
    response_events = [event for event in events if event["type"] == "response_action"]
    assert ids_event["execution_id"] == "bcm-demo-1"
    assert [event["action"] for event in response_events] == ["isolate_ecu", "mark_untrusted"]
    assert all(event["execution_id"] == "bcm-demo-1" for event in response_events)
    assert not runtime.response_engine.is_ecu_trusted("BCM")

    message = create_message(
        ecu="BCM", message_type="command", data={"command": "unlock"}, sequence=1
    )
    receipt = runtime.publish_and_wait_for_receiver(BCM_COMMAND, message)
    assert receipt["consumed"] is False
    assert runtime.bcm.telemetry()["doors_locked"] is True
    assert publisher.messages[-1][0] == BCM_COMMAND
