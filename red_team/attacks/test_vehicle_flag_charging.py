from digital_twin.charging_controller import ChargingController
from digital_twin.vehicle_state import VehicleState
from network.mqtt_config import CHARGING_TELEMETRY
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.vehicle_flag_charging import VehicleFlagChargingAttack


class RecordingPublisher:
    def __init__(self, published=True):
        self.published = published
        self.messages = []

    def publish(self, topic, message, qos=1):
        self.messages.append((topic, message, qos))
        return self.published


def make_runtime(published=True):
    state = VehicleState(battery_soc=80)
    runtime = type("Runtime", (), {})()
    runtime.state = state
    runtime.charging = ChargingController(state)
    runtime.publisher = RecordingPublisher(published)
    def publish_charging_session(message, execution_id=None):
        topic_published = runtime.publisher.publish(CHARGING_TELEMETRY, message, qos=1)
        if not topic_published:
            return {"published": False, "consumed": False}
        consumed = runtime.charging.consume_session_telemetry(message)
        return {"published": True, "consumed": bool(consumed.get("processed")), "receiver_result": consumed}
    runtime.publish_charging_session = publish_charging_session
    return runtime


def test_attack_is_registered_and_targets_charging_controller():
    assert ATTACK_REGISTRY["vehicle_flag_charging"] is VehicleFlagChargingAttack
    assert VehicleFlagChargingAttack.target == "CHG"


def test_attack_session_identity_is_rejected_without_mutating_controller():
    runtime = make_runtime()
    result = VehicleFlagChargingAttack.execute(runtime, {}).as_dict()
    topic, message, qos = runtime.publisher.messages[0]

    assert result["status"] == "completed"
    assert result["target"] == "CHG"
    assert result["details"]["session_id"] == "CHG-SESSION-SIM-001"
    assert result["details"]["manipulated_field"] == "vehicle_id"
    assert result["details"]["vehicle_id_after"] == "SEV-ALTERED-999"
    assert result["details"]["vehicle_flag"] == "NORMAL"
    assert result["details"]["session_status"] == "idle"
    assert runtime.charging.vehicle_flag == "NORMAL"
    assert topic == CHARGING_TELEMETRY
    assert qos == 1
    assert message["ecu"] == "CHG"
    assert message["data"]["vehicle_flag"] == "FLAGGED"
    assert message["data"]["session_id"] == "CHG-SESSION-SIM-001"
    assert result["details"]["consumed"] is False
    assert result["details"]["receiver_result"]["detected"] is True


def test_publish_failure_does_not_mutate_authoritative_session():
    runtime = make_runtime(published=False)
    result = VehicleFlagChargingAttack.execute(runtime, {}).as_dict()
    assert result["status"] == "failed"
    assert result["details"]["published"] is False
    assert runtime.charging.vehicle_flag == "NORMAL"
    assert runtime.charging.active_session_id is None


def test_invalid_parameters_and_missing_runtime_fail_clearly():
    for params in ({"vehicle_flag": "NORMAL"}, {"vehicle_id": " "}, None):
        try:
            VehicleFlagChargingAttack.validate(params)
            assert False, "invalid parameters should be rejected"
        except ValueError:
            pass
    try:
        VehicleFlagChargingAttack.execute(None, {})
        assert False, "missing runtime should be rejected"
    except RuntimeError as exc:
        assert "Charging Controller" in str(exc)


def test_manager_executes_attack_and_emits_result_events():
    events = []
    manager = AttackExecutionManager(events.append)
    runtime = make_runtime()
    started = manager.start("vehicle_flag_charging", {}, runtime)
    manager._futures[started["execution_id"]].result(timeout=2)
    completed = manager.status(started["execution_id"])
    assert completed["status"] == "completed"
    assert completed["result"]["details"]["vehicle_flag"] == "NORMAL"
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    manager._pool.shutdown(wait=True)
