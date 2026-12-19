from backend import main
from types import SimpleNamespace
from digital_twin.bcm import BCM
from digital_twin.bms import BMS
from digital_twin.camera_module import CameraModule
from digital_twin.charging_controller import ChargingController
from digital_twin.ota_manager import OTAManager
from digital_twin.tcu import TCU
from digital_twin.vehicle_state import VehicleState
from network.mqtt_config import CHARGING_TELEMETRY, TCU_TELEMETRY
from red_team.data_spoofing import DataSpoofingAttacker
from red_team.attack_manager import AttackExecutionManager
from simulation.carla_bridge import CameraCapture


def test_attack_catalogue_launch_status_and_unknown_id(monkeypatch):
    events = []
    runtime = type("Runtime", (), {})()
    runtime.running = True
    runtime.state = VehicleState(battery_soc=80)
    runtime.bcm = BCM(runtime.state)
    runtime.bms = BMS(runtime.state)
    runtime.manager = SimpleNamespace(ecus={"BCM": runtime.bcm, "BMS": runtime.bms})
    runtime.charging = ChargingController(runtime.state)
    camera_bridge = SimpleNamespace(
        camera=object(), camera_view="rear",
        get_camera_capture=lambda: CameraCapture(bytes((0, 0, 255, 255)) * 4, 1, 1.0, 2, 2),
    )
    runtime.camera = CameraModule(runtime.state, camera_bridge)
    runtime.bridge = SimpleNamespace(
        vehicle=SimpleNamespace(id=123), autopilot_enabled=False, controls=[],
        camera=camera_bridge.camera, camera_view="rear",
        set_front_left_door=lambda opened: {
            "door": "FL", "action": "unsupported", "supported": False,
            "succeeded": False, "type_id": "vehicle.tesla.model3",
            "reason": "Vehicle blueprint declares has_dynamic_doors=False.",
        },
        get_front_left_door_status=lambda: {
            "door": "FL", "type_id": "vehicle.tesla.model3", "supported": False,
            "last_action": {"action": "unsupported", "supported": False, "succeeded": False},
            "open_state": None,
        },
    )
    runtime.bcm.carla_bridge = runtime.bridge

    class FakeVCU:
        throttle = 0.0
        brake = 0.0
        steer = 0.0

        def apply_command(self, throttle=0.0, brake=0.0, steer=0.0):
            self.throttle, self.brake, self.steer = throttle, brake, steer
            runtime.bridge.controls.append({"throttle": throttle, "brake": brake, "steer": steer})

    runtime.vcu = FakeVCU()
    runtime.acu = SimpleNamespace(vehicle_state=runtime.state, target_speed_kmh=28.0)
    runtime.autonomous_target_speed_kmh = 28.0
    runtime.get_ground_truth = lambda: {"speed_kmh": 0.4, "location": {"x": 1, "y": 2, "z": 0}}
    runtime.set_manual_mode = lambda: setattr(runtime.state, "autonomous_mode", False)

    def restore_autonomy(target_speed_kmh=None, replan=True):
        runtime.state.autonomous_mode = True
        runtime.bridge.autopilot_enabled = True
        return {"enabled": True, "target_speed_kmh": target_speed_kmh}

    runtime.set_autonomous_mode = restore_autonomy
    runtime.ota = OTAManager(VehicleState(battery_soc=80))
    runtime.state.reported_gps = {"x": 1.0, "y": 2.0, "z": 3.0, "source": "CARLA"}
    runtime.tcu = TCU(runtime.state, SimpleNamespace(get_ground_truth_state=lambda: {"location": {"x": 10, "y": 20, "z": 3}, "timestamp": 1}))
    runtime.get_ground_truth = lambda: {"location": {"x": 10.0, "y": 20.0, "z": 3.0}}
    published_messages = []

    class RecordingPublisher:
        def publish(self, topic, message, qos=1):
            published_messages.append((topic, message, qos))
            return True

    publisher = RecordingPublisher()
    runtime.publisher = publisher
    runtime.data_attacker = DataSpoofingAttacker(publisher)
    def deliver_bcm(command, execution_id=None):
        message = {"ecu": "BCM", "message_type": "command", "message_id": "api-bcm", "data": {"command": command}}
        receiver_result = runtime.bcm.consume_command(message)
        return {"published": True, "consumed": True, "receiver_result": receiver_result}
    runtime.deliver_bcm_command = deliver_bcm
    def deliver_gps(scenario, execution_id=None):
        sent = runtime.data_attacker.publish_attack(scenario)
        received = runtime.tcu.consume_telemetry(scenario.message) if sent else {}
        return {"published": sent, "consumed": bool(received), "receiver_result": received}
    runtime.publish_gps_attack = deliver_gps
    def deliver_charging(message, execution_id=None):
        sent = publisher.publish(CHARGING_TELEMETRY, message, qos=1)
        received = runtime.charging.consume_session_telemetry(message) if sent else {}
        return {"published": sent, "consumed": bool(received.get("processed")), "receiver_result": received}
    runtime.publish_charging_session = deliver_charging
    monkeypatch.setattr(main.service, "runtime", runtime)
    monkeypatch.setattr(main.service, "attack_manager", AttackExecutionManager(events.append))

    assert [row["attack_id"] for row in main.attack_catalogue()] == [
        "cloud_update", "ecu_update_threat", "unlock_lock", "geolocation_spoofing",
        "vehicle_flag_charging", "dashcam_rear_camera", "self_driving_control",
        "maintenance_log_manipulation",
    ]

    from fastapi import HTTPException
    try:
        main.start_attack_execution("not-registered", main.AttackExecutionRequest())
        assert False, "unknown ID should be rejected"
    except HTTPException as exc:
        assert exc.status_code == 422
    try:
        main.start_attack_execution("cloud_update", main.AttackExecutionRequest(parameters={"version": " "}))
        assert False, "invalid parameter should be rejected"
    except HTTPException as exc:
        assert exc.status_code == 422

    started = main.start_attack_execution("cloud_update", main.AttackExecutionRequest())
    execution_id = started["execution_id"]
    execution = main.service.attack_manager._futures[execution_id]
    execution.result(timeout=2)
    status = main.attack_execution_status(execution_id)
    assert status["status"] == "completed"
    cloud_details = status["result"]["details"]
    assert cloud_details["execution_id"] == execution_id
    assert cloud_details["outcome"] == "REJECTED"
    assert cloud_details["delivery_confirmed"] is True
    assert cloud_details["ota_evidence"]["received"] is True
    assert cloud_details["bms_evidence"]["resulting_update_state"] == "rejected_by_ota"
    main.service.handle_runtime_event({"type": "attack_execution", "execution": status})
    persisted = next(
        row for row in main.history_attacks(limit=50)
        if row.get("execution_id") == execution_id
    )
    assert persisted["result"]["details"]["package_id"] == cloud_details["package_id"]

    ecu_started = main.start_attack_execution(
        "ecu_update_threat",
        main.AttackExecutionRequest(parameters={"target_ecu": "BCM", "version": "4.2.1-tampered"}),
    )
    ecu_id = ecu_started["execution_id"]
    main.service.attack_manager._futures[ecu_id].result(timeout=2)
    ecu_status = main.attack_execution_status(ecu_id)
    assert ecu_status["status"] == "completed"
    assert ecu_status["result"]["target"] == "BCM"
    assert ecu_status["result"]["details"]["package_integrity"] == "tampered"
    assert ecu_status["result"]["details"]["firmware_after"] == "1.0.0"
    assert ecu_status["result"]["details"]["update_state"] == "rejected_by_ota"

    unlock_started = main.start_attack_execution("unlock_lock", main.AttackExecutionRequest())
    unlock_id = unlock_started["execution_id"]
    main.service.attack_manager._futures[unlock_id].result(timeout=2)
    unlock_status = main.attack_execution_status(unlock_id)
    assert unlock_status["status"] == "completed"
    assert unlock_status["result"]["details"]["doors_locked_before"] is True
    assert unlock_status["result"]["details"]["doors_locked_after"] is False
    assert unlock_status["result"]["details"]["carla_door_supported"] is False
    assert unlock_status["result"]["details"]["carla_door_action_succeeded"] is False

    geo_started = main.start_attack_execution(
        "geolocation_spoofing",
        main.AttackExecutionRequest(parameters={"x": 700.25, "y": -800.5, "z": 12}),
    )
    geo_id = geo_started["execution_id"]
    main.service.attack_manager._futures[geo_id].result(timeout=2)
    geo_status = main.attack_execution_status(geo_id)
    assert geo_status["status"] == "completed"
    assert geo_status["result"]["target"] == "TCU"
    assert geo_status["result"]["details"]["reported_coordinates"] == {
        "x": 700.25, "y": -800.5, "z": 12.0
    }
    assert geo_status["result"]["details"]["actual_ground_truth"] == {
        "x": 10.0, "y": 20.0, "z": 3.0
    }
    assert geo_status["result"]["details"]["carla_position_modified"] is False
    assert published_messages[-1][0] == TCU_TELEMETRY
    assert published_messages[-1][1]["data"]["reported_gps"] == {
        "x": 700.25, "y": -800.5, "z": 12.0
    }
    assert runtime.state.reported_gps["x"] == 700.25

    charging_started = main.start_attack_execution(
        "vehicle_flag_charging", main.AttackExecutionRequest()
    )
    charging_id = charging_started["execution_id"]
    main.service.attack_manager._futures[charging_id].result(timeout=2)
    charging_status = main.attack_execution_status(charging_id)
    assert charging_status["status"] == "completed"
    assert charging_status["result"]["target"] == "CHG"
    assert charging_status["result"]["details"]["session_id"] == "CHG-SESSION-SIM-001"
    assert charging_status["result"]["details"]["vehicle_flag"] == "NORMAL"
    assert charging_status["result"]["details"]["session_status"] == "idle"
    assert runtime.charging.vehicle_flag == "NORMAL"
    assert published_messages[-1][0] == CHARGING_TELEMETRY
    assert published_messages[-1][1]["data"]["vehicle_id"] == "SEV-ALTERED-999"
    assert charging_status["result"]["details"]["consumed"] is False

    camera_started = main.start_attack_execution(
        "dashcam_rear_camera", main.AttackExecutionRequest(parameters={"mode": "blackout"})
    )
    camera_id = camera_started["execution_id"]
    main.service.attack_manager._futures[camera_id].result(timeout=2)
    camera_status = main.attack_execution_status(camera_id)
    assert camera_status["status"] == "completed"
    assert camera_status["result"]["target"] == "CAM"
    assert camera_status["result"]["details"]["camera_id"] == "rear"
    assert camera_status["result"]["details"]["feed_status"] == "blackout"

    driving_started = main.start_attack_execution(
        "self_driving_control",
        main.AttackExecutionRequest(parameters={"duration_s": 0.1, "throttle": 0.15, "steer": 0.1}),
    )
    driving_id = driving_started["execution_id"]
    main.service.attack_manager._futures[driving_id].result(timeout=2)
    driving_status = main.attack_execution_status(driving_id)
    assert driving_status["status"] == "completed"
    assert driving_status["result"]["details"]["target_vehicle"] == "123"
    assert driving_status["result"]["details"]["injected_command"] == {
        "throttle": 0.15, "brake": 0.0, "steer": 0.1
    }
    assert runtime.bridge.controls[-1] == {"throttle": 0.0, "brake": 0.0, "steer": 0.0}

    cancel_started = main.start_attack_execution(
        "self_driving_control", main.AttackExecutionRequest(parameters={"duration_s": 2.0})
    )
    cancel_id = cancel_started["execution_id"]
    assert main.stop_attack_execution(cancel_id)["ok"] is True
    main.service.attack_manager._futures[cancel_id].result(timeout=2)
    assert main.attack_execution_status(cancel_id)["status"] == "cancelled"
    try:
        main.attack_execution_status("missing")
        assert False, "unknown execution should return 404"
    except HTTPException as exc:
        assert exc.status_code == 404
    assert [event["execution"]["status"] for event in events] == (
        ["running", "completed"] * 4
        +         ["running", "completed"]
        + ["running", "completed"] * 2
        + ["running", "cancelled"]
    )
