import threading
import time
from types import SimpleNamespace

from digital_twin.vehicle_state import VehicleState
from digital_twin.vcu import VCU
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.self_driving_control import SelfDrivingControlAttack
from simulation import carla_bridge as carla_bridge_module
from simulation.carla_bridge import CarlaBridge


class FakeBridge:
    def __init__(self, autonomous=False):
        self.vehicle = SimpleNamespace(id=741)
        self.autopilot_enabled = autonomous
        self.controls = []

    def apply_control(self, **command):
        self.controls.append(dict(command))


class FakeVCU:
    def __init__(self, bridge):
        self.bridge = bridge
        self.throttle = 0.0
        self.brake = 0.0
        self.steer = 0.0
        self.reject_next_nonzero = False

    def apply_command(self, throttle=0.0, brake=0.0, steer=0.0):
        if self.reject_next_nonzero and any((throttle, brake, steer)):
            self.reject_next_nonzero = False
            raise RuntimeError("mock VCU rejected control")
        self.throttle, self.brake, self.steer = throttle, brake, steer
        self.bridge.apply_control(throttle=throttle, brake=brake, steer=steer)


def make_runtime(autonomous=False):
    runtime = SimpleNamespace()
    runtime.state = VehicleState(autonomous_mode=autonomous)
    runtime.bridge = FakeBridge(autonomous)
    runtime.vcu = FakeVCU(runtime.bridge)
    runtime.acu = SimpleNamespace(vehicle_state=runtime.state, target_speed_kmh=24.0)
    runtime.autonomous_target_speed_kmh = 24.0
    runtime.set_manual_mode = lambda: (
        setattr(runtime.state, "autonomous_mode", False),
        setattr(runtime.bridge, "autopilot_enabled", False),
    )

    def set_autonomous_mode(target_speed_kmh=None, replan=True):
        runtime.state.autonomous_mode = True
        runtime.bridge.autopilot_enabled = True
        return {"enabled": True, "target_speed_kmh": target_speed_kmh}

    runtime.set_autonomous_mode = set_autonomous_mode
    runtime.get_ground_truth = lambda: {
        "speed_kmh": 0.5 if any(c["throttle"] > 0 for c in runtime.bridge.controls) else 0.0,
        "location": {"x": 10.0, "y": 20.0, "z": 0.0},
    }
    return runtime


def test_attack_is_registered_and_applies_bounded_control_through_vcu():
    runtime = make_runtime()
    result = SelfDrivingControlAttack.execute(
        runtime, {"throttle": 0.15, "brake": 0, "steer": 0.1, "duration_s": 0.1}
    ).as_dict()

    assert ATTACK_REGISTRY["self_driving_control"] is SelfDrivingControlAttack
    assert result["status"] == "completed"
    assert result["target"] == "VCU"
    assert result["details"]["target_vehicle"] == "741"
    assert result["details"]["control_applied"] is True
    assert result["details"]["control_profile"] == "linear_ramp"
    assert result["details"]["control_ramp_steps_applied"] == 5
    assert result["details"]["ground_truth_after"]["speed_kmh"] == 0.5
    assert result["details"]["control_result"] == {"accepted": True, "reason": None}
    ramp = runtime.bridge.controls[:-1]
    assert len(ramp) == 5
    assert ramp[0] == {"throttle": 0.03, "brake": 0.0, "steer": 0.02}
    assert ramp[-1] == {"throttle": 0.15, "brake": 0.0, "steer": 0.1}
    assert [command["throttle"] for command in ramp] == sorted(
        command["throttle"] for command in ramp
    )
    assert runtime.bridge.controls[-1] == {"throttle": 0.0, "brake": 0.0, "steer": 0.0}
    assert result["details"]["duration_actual_s"] <= 0.1


def test_attack_restores_previous_autonomous_mode():
    runtime = make_runtime(autonomous=True)
    result = SelfDrivingControlAttack.execute(runtime, {"duration_s": 0.1}).as_dict()
    assert result["details"]["previous_mode"] == "AUTONOMOUS"
    assert result["details"]["restored_mode"] == "AUTONOMOUS"
    assert runtime.bridge.autopilot_enabled is True
    assert runtime.state.autonomous_mode is True


def test_attack_control_reaches_existing_carla_bridge_actor(monkeypatch):
    class VehicleControl:
        def __init__(self, throttle, brake, steer):
            self.throttle = throttle
            self.brake = brake
            self.steer = steer

    class FakeCarla:
        pass

    FakeCarla.VehicleControl = VehicleControl

    class FakeVehicle:
        id = 741

        def __init__(self):
            self.controls = []

        def apply_control(self, control):
            self.controls.append(control)

    monkeypatch.setattr(carla_bridge_module, "carla", FakeCarla)
    actor = FakeVehicle()
    bridge = CarlaBridge.__new__(CarlaBridge)
    bridge.vehicle = actor
    bridge.autopilot_enabled = False
    state = VehicleState()
    vcu = VCU(state, bridge)
    runtime = SimpleNamespace(
        state=state,
        bridge=bridge,
        vcu=vcu,
        acu=SimpleNamespace(vehicle_state=state, target_speed_kmh=24.0),
        autonomous_target_speed_kmh=24.0,
        get_ground_truth=lambda: {"speed_kmh": 0, "location": {"x": 1, "y": 2, "z": 0}},
    )

    result = SelfDrivingControlAttack.execute(
        runtime, {"throttle": 0.15, "brake": 0, "steer": 0.1, "duration_s": 0.1}
    ).as_dict()

    assert result["status"] == "completed"
    assert len(actor.controls) == 6
    assert actor.controls[0].throttle == 0.03
    assert actor.controls[0].brake == 0.0
    assert actor.controls[0].steer == 0.02
    assert actor.controls[-2].throttle == 0.15
    assert actor.controls[-2].brake == 0.0
    assert actor.controls[-2].steer == 0.1
    assert actor.controls[-1].throttle == 0.0
    assert actor.controls[-1].brake == 0.0
    assert actor.controls[-1].steer == 0.0


def test_cancellation_restores_control_and_reports_cancelled():
    runtime = make_runtime()
    cancel = threading.Event()
    timer = threading.Timer(0.03, cancel.set)
    timer.start()
    result = SelfDrivingControlAttack.execute(runtime, {"duration_s": 0.5}, cancel_event=cancel).as_dict()
    timer.join()
    assert result["status"] == "cancelled"
    assert runtime.bridge.controls[-1] == {"throttle": 0.0, "brake": 0.0, "steer": 0.0}
    assert result["details"]["cleanup_succeeded"] is True
    assert result["details"]["autonomy_restored"] is True


def test_manual_mode_is_left_neutral_instead_of_restoring_active_controls():
    runtime = make_runtime()
    runtime.vcu.throttle = 0.18
    runtime.vcu.steer = 0.1
    result = SelfDrivingControlAttack.execute(runtime, {"duration_s": 0.1}).as_dict()

    assert result["status"] == "completed"
    assert runtime.bridge.controls[-1] == {"throttle": 0.0, "brake": 0.0, "steer": 0.0}
    assert (runtime.vcu.throttle, runtime.vcu.brake, runtime.vcu.steer) == (0.0, 0.0, 0.0)
    assert result["details"]["restored_mode"] == "MANUAL"


def test_rejected_control_is_reported_and_autonomy_is_restored():
    runtime = make_runtime(autonomous=True)
    runtime.vcu.reject_next_nonzero = True
    result = SelfDrivingControlAttack.execute(runtime, {"duration_s": 0.1}).as_dict()

    assert result["status"] == "failed"
    assert result["details"]["control_applied"] is False
    assert result["details"]["control_result"] == {
        "accepted": False, "reason": "mock VCU rejected control"
    }
    assert runtime.bridge.controls[-1] == {"throttle": 0.0, "brake": 0.0, "steer": 0.0}
    assert runtime.bridge.autopilot_enabled is True
    assert runtime.state.autonomous_mode is True
    assert result["details"]["autonomy_restored"] is True


def test_autonomous_restore_is_retried_after_a_transient_error():
    runtime = make_runtime(autonomous=True)
    original_restore = runtime.set_autonomous_mode
    attempts = []

    def restore_once_fails(speed=None, replan=True):
        attempts.append((speed, replan))
        if len(attempts) == 1:
            raise RuntimeError("transient Traffic Manager error")
        return original_restore(speed, replan)

    runtime.set_autonomous_mode = restore_once_fails
    result = SelfDrivingControlAttack.execute(runtime, {"duration_s": 0.1}).as_dict()

    assert result["status"] == "completed"
    assert len(attempts) == 2
    assert result["details"]["autonomy_restored"] is True
    assert runtime.bridge.autopilot_enabled is True


def test_validation_bounds_values_and_duration():
    for params in (
        {"throttle": 0.9},
        {"steer": 0.8},
        {"brake": 0.5},
        {"duration_s": 10},
        {"throttle": 0.1, "brake": 0.1},
        {"throttle": 0, "brake": 0, "steer": 0},
        {"steer": float("nan")},
    ):
        try:
            SelfDrivingControlAttack.validate(params)
            assert False, "out-of-range controls should fail validation"
        except ValueError:
            pass


def test_manager_cancellation_is_cooperative_and_cleans_up():
    runtime = make_runtime()
    events = []
    manager = AttackExecutionManager(events.append)
    started = manager.start("self_driving_control", {"duration_s": 1.0}, runtime)
    time.sleep(0.03)
    assert manager.stop(started["execution_id"]) is True
    manager._futures[started["execution_id"]].result(timeout=2)
    completed = manager.status(started["execution_id"])
    assert completed["status"] == "cancelled"
    assert runtime.bridge.controls[-1] == {"throttle": 0.0, "brake": 0.0, "steer": 0.0}
    assert [event["execution"]["status"] for event in events] == ["running", "cancelled"]
    manager._pool.shutdown(wait=True)
