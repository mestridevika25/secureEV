from digital_twin.vehicle_state import VehicleState
from digital_twin.tcu import TCU
from network.mqtt_config import TCU_TELEMETRY
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.geolocation_spoofing import GeolocationSpoofingAttack
from red_team.data_spoofing import DataSpoofingAttacker


class RecordingPublisher:
    def __init__(self, result=True):
        self.result = result
        self.messages = []

    def publish(self, topic, message, qos=1):
        self.messages.append((topic, message, qos))
        return self.result


def make_runtime(publish=True):
    state = VehicleState(battery_soc=80)
    state.reported_gps = {"x": 1.0, "y": 2.0, "z": 3.0, "source": "CARLA"}
    publisher = RecordingPublisher(result=publish)
    runtime = type("Runtime", (), {})()
    runtime.state = state
    runtime.data_attacker = DataSpoofingAttacker(publisher)
    class Bridge:
        def __init__(self):
            self.vehicle = type("Actor", (), {"id": 19, "transform": (101.0, 202.0, 4.0)})()
            self.transform_writes = 0

        def get_ground_truth_state(self):
            x, y, z = self.vehicle.transform
            return {"location": {"x": x, "y": y, "z": z}, "timestamp": 1}

        def set_transform(self, transform):
            self.vehicle.transform = transform
            self.transform_writes += 1

    runtime.bridge = Bridge()
    runtime.tcu = TCU(state, runtime.bridge)
    def publish_gps_attack(scenario, execution_id=None):
        runtime.last_attack_execution_id = execution_id
        sent = runtime.data_attacker.publish_attack(scenario)
        if not sent:
            return {"published": False, "consumed": False}
        consumed = runtime.tcu.consume_telemetry(scenario.message)
        return {"published": True, "consumed": True, "receiver_result": consumed}
    runtime.publish_gps_attack = publish_gps_attack
    runtime.get_ground_truth = lambda: {
        **runtime.bridge.get_ground_truth_state()
    }
    return runtime, publisher


def test_attack_registration_and_existing_tcu_mqtt_path():
    assert ATTACK_REGISTRY["geolocation_spoofing"] is GeolocationSpoofingAttack
    runtime, publisher = make_runtime()
    result = GeolocationSpoofingAttack.execute(
        runtime, {"x": 500.5, "y": -600.25, "z": 9}
    ).as_dict()

    assert result["attack_id"] == "geolocation_spoofing"
    assert result["status"] == "completed"
    assert result["target"] == "TCU"
    assert result["details"]["reported_coordinates"] == {
        "x": 500.5, "y": -600.25, "z": 9.0
    }
    assert result["details"]["actual_ground_truth"] == {
        "x": 101.0, "y": 202.0, "z": 4.0
    }
    assert result["details"]["actual_ground_truth_before"] == result["details"]["actual_ground_truth_after"]
    assert result["details"]["carla_position_unchanged_during_injection"] is True
    assert result["details"]["carla_position_modified"] is False
    topic, message, qos = publisher.messages[0]
    assert topic == TCU_TELEMETRY
    assert qos == 1
    assert message["ecu"] == "TCU"
    assert message["data"]["reported_gps"] == result["details"]["reported_coordinates"]
    assert runtime.state.reported_gps["x"] == 500.5
    assert runtime.bridge.vehicle.transform == (101.0, 202.0, 4.0)
    assert runtime.bridge.transform_writes == 0
    assert result["details"]["receiver_result"]["processed"] is True
    assert runtime.tcu.telemetry()["gps_source"] == "GNSS"
    runtime.tcu.update()
    assert runtime.state.reported_gps["x"] == 500.5


def test_relative_offset_demo_uses_live_position_and_reports_detection_margin():
    runtime, publisher = make_runtime()
    result = GeolocationSpoofingAttack.execute(
        runtime,
        {"coordinate_mode": "offset", "x": 20, "y": -20, "z": 0},
    ).as_dict()

    details = result["details"]
    assert result["status"] == "completed"
    assert details["coordinate_mode"] == "offset"
    assert details["coordinate_input"] == {"x": 20.0, "y": -20.0, "z": 0.0}
    assert details["reported_coordinates"] == {"x": 121.0, "y": 182.0, "z": 4.0}
    assert details["gps_deviation_m"] == 28.284271247461902
    assert details["expected_detection"] is True
    assert details["detection_tolerance_m"] == 5.0
    assert publisher.messages[0][1]["data"]["reported_gps"] == details["reported_coordinates"]
    assert runtime.bridge.vehicle.transform == (101.0, 202.0, 4.0)


def test_publish_failure_returns_failed_structured_result():
    runtime, _ = make_runtime(publish=False)
    result = GeolocationSpoofingAttack.execute(runtime, {}).as_dict()
    assert result["status"] == "failed"
    assert result["details"]["published"] is False
    assert result["details"]["coordinate_mode"] == "offset"
    assert result["details"]["reported_coordinates"] == {
        "x": 121.0, "y": 182.0, "z": 4.0
    }


def test_tcu_consumes_received_message_and_preserves_independent_ground_truth():
    runtime, _publisher = make_runtime()
    result = GeolocationSpoofingAttack.execute(runtime, {"x": 70, "y": 80, "z": 9}).as_dict()
    assert result["details"]["consumed"] is True
    assert runtime.state.reported_gps["x"] == 70
    assert runtime.get_ground_truth()["location"]["x"] == 101


def test_attack_manager_correlates_gps_execution_with_receiver_result():
    runtime, _publisher = make_runtime()
    manager = AttackExecutionManager()
    execution = manager.start("geolocation_spoofing", {}, runtime)
    manager._futures[execution["execution_id"]].result(timeout=2)

    completed = manager.status(execution["execution_id"])
    assert runtime.last_attack_execution_id == execution["execution_id"]
    assert completed["result"]["details"]["execution_id"] == execution["execution_id"]
    manager._pool.shutdown(wait=True)


def test_invalid_coordinates_and_missing_attacker_are_rejected():
    for params in (
        {"x": float("nan")},
        {"y": "west"},
        {"z": True},
        {"coordinate_mode": []},
        {"coordinate_mode": "absolute", "x": 1, "y": 2},
        None,
    ):
        try:
            GeolocationSpoofingAttack.validate(params)
            assert False, "invalid coordinates should be rejected"
        except ValueError:
            pass
    try:
        GeolocationSpoofingAttack.execute(None, {})
        assert False, "missing runtime should be rejected"
    except RuntimeError:
        pass


def test_manager_passes_runtime_and_publishes_execution_events():
    events = []
    manager = AttackExecutionManager(events.append)
    runtime, _ = make_runtime()
    started = manager.start("geolocation_spoofing", {}, runtime)
    manager._futures[started["execution_id"]].result(timeout=2)
    completed = manager.status(started["execution_id"])
    assert completed["status"] == "completed"
    assert completed["result"]["attack_id"] == "geolocation_spoofing"
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    manager._pool.shutdown(wait=True)
