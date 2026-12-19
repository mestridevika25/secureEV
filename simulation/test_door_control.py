from types import SimpleNamespace
import inspect

from digital_twin.bcm import BCM
from digital_twin.vehicle_state import VehicleState
from simulation import carla_bridge as carla_bridge_module
from simulation.carla_bridge import DEFAULT_VEHICLE_BLUEPRINT, CarlaBridge
from red_team.attacks.unlock_lock import UnlockLockAttack


class DoorBlueprint:
    def __init__(self, supported):
        self.supported = supported

    def has_attribute(self, name):
        return name == "has_dynamic_doors"

    def get_attribute(self, _name):
        return SimpleNamespace(as_bool=lambda: self.supported)


class DoorVehicle:
    type_id = "vehicle.test.doors"

    def __init__(self):
        self.calls = []
        self.fail_next_call = False

    def open_door(self, door):
        if self.fail_next_call:
            self.fail_next_call = False
            raise RuntimeError("open failed")
        self.calls.append(("open", door))

    def close_door(self, door):
        if self.fail_next_call:
            self.fail_next_call = False
            raise RuntimeError("close failed")
        self.calls.append(("close", door))


def make_bridge(monkeypatch, supported):
    class FakeCarla:
        class VehicleDoor:
            FL = "front-left"

    monkeypatch.setattr(carla_bridge_module, "carla", FakeCarla)
    vehicle = DoorVehicle()
    bridge = CarlaBridge.__new__(CarlaBridge)
    bridge.vehicle = vehicle
    bridge.world = SimpleNamespace(
        get_blueprint_library=lambda: SimpleNamespace(
            find=lambda _type_id: DoorBlueprint(supported)
        )
    )
    bridge._front_left_door_actor = vehicle
    bridge._front_left_door_commanded_open_state = None
    bridge._last_front_left_door_action = {}
    return bridge, vehicle


def test_bridge_calls_only_native_front_left_open_and_close(monkeypatch):
    bridge, vehicle = make_bridge(monkeypatch, True)
    assert bridge.get_front_left_door_status()["commanded_open_state"] is None
    opened = bridge.set_front_left_door(True)
    repeated_open = bridge.set_front_left_door(True)
    closed = bridge.set_front_left_door(False)
    repeated_close = bridge.set_front_left_door(False)
    reopened = bridge.set_front_left_door(True)

    assert vehicle.calls == [
        ("open", "front-left"), ("close", "front-left"), ("open", "front-left")
    ]
    assert opened["succeeded"] is True and opened["supported"] is True
    assert opened["native_call_attempted"] is True
    assert opened["commanded_open_state"] is True
    assert repeated_open["succeeded"] is True
    assert repeated_open["native_call_attempted"] is False
    assert repeated_open["already_in_requested_state"] is True
    assert closed["succeeded"] is True and closed["door"] == "FL"
    assert closed["commanded_open_state"] is False
    assert repeated_close["native_call_attempted"] is False
    assert repeated_close["already_in_requested_state"] is True
    assert reopened["native_call_attempted"] is True
    assert bridge.get_front_left_door_status()["open_state"] is None
    assert bridge.get_front_left_door_status()["physical_readback_available"] is False


def test_failed_native_door_call_does_not_change_commanded_state(monkeypatch):
    bridge, vehicle = make_bridge(monkeypatch, True)
    vehicle.fail_next_call = True
    failed_open = bridge.set_front_left_door(True)
    assert failed_open["succeeded"] is False
    assert failed_open["native_call_attempted"] is True
    assert failed_open["commanded_open_state"] is None
    assert bridge.get_front_left_door_status()["commanded_open_state"] is None

    assert bridge.set_front_left_door(True)["succeeded"] is True
    vehicle.fail_next_call = True
    failed_close = bridge.set_front_left_door(False)
    assert failed_close["succeeded"] is False
    assert failed_close["commanded_open_state"] is True
    assert bridge.get_front_left_door_status()["commanded_open_state"] is True


def test_replacing_actor_resets_commanded_door_state(monkeypatch):
    bridge, old_vehicle = make_bridge(monkeypatch, True)
    bridge.set_front_left_door(True)
    replacement = DoorVehicle()
    replacement.type_id = "vehicle.test.replacement"
    bridge.vehicle = replacement

    status = bridge.get_front_left_door_status()
    assert status["commanded_open_state"] is None
    result = bridge.set_front_left_door(True)
    assert result["native_call_attempted"] is True
    assert replacement.calls == [("open", "front-left")]
    assert old_vehicle.calls == [("open", "front-left")]

    bridge.vehicle = None
    assert bridge.get_front_left_door_status()["commanded_open_state"] is None


def test_charger_capability_and_actor_identity_are_reported(monkeypatch):
    bridge, vehicle = make_bridge(monkeypatch, True)
    vehicle.id = 47
    vehicle.type_id = DEFAULT_VEHICLE_BLUEPRINT
    assert inspect.signature(CarlaBridge.spawn_vehicle).parameters["blueprint_id"].default == DEFAULT_VEHICLE_BLUEPRINT

    status = bridge.get_vehicle_status()
    assert status == {
        "spawned": True,
        "actor_id": 47,
        "type_id": DEFAULT_VEHICLE_BLUEPRINT,
        "door_animation_supported": True,
    }


def test_bridge_default_spawns_one_charger_actor():
    requested = []
    vehicle = DoorVehicle()
    vehicle.type_id = DEFAULT_VEHICLE_BLUEPRINT
    vehicle.id = 74
    blueprint = DoorBlueprint(True)
    spawn_point = SimpleNamespace(location="spawn-0")
    world = SimpleNamespace(
        get_blueprint_library=lambda: SimpleNamespace(
            find=lambda blueprint_id: requested.append(blueprint_id) or blueprint
        ),
        get_map=lambda: SimpleNamespace(get_spawn_points=lambda: [spawn_point]),
        spawn_actor=lambda _blueprint, _spawn: requested.append("spawn_actor") or vehicle,
    )
    bridge = CarlaBridge.__new__(CarlaBridge)
    bridge.vehicle = None
    bridge._front_left_door_actor = None
    bridge._front_left_door_commanded_open_state = None
    bridge._last_front_left_door_action = {}
    bridge.world = world

    spawned = bridge.spawn_vehicle()

    assert spawned is vehicle
    assert requested == [DEFAULT_VEHICLE_BLUEPRINT, "spawn_actor"]
    assert bridge.get_vehicle_status()["door_animation_supported"] is True


def test_unsupported_blueprint_does_not_call_door_api_or_claim_success(monkeypatch):
    bridge, vehicle = make_bridge(monkeypatch, False)
    result = bridge.set_front_left_door(True)

    assert vehicle.calls == []
    assert result["type_id"] == "vehicle.test.doors"
    assert result["supported"] is False
    assert result["succeeded"] is False
    assert result["action"] == "unsupported"


def test_bcm_keeps_logical_lock_state_separate_from_carla_door_action():
    actions = []
    bridge = SimpleNamespace(
        set_front_left_door=lambda opened: actions.append(opened) or {
            "door": "FL", "action": "open" if opened else "close",
            "supported": False, "succeeded": False,
            "type_id": "vehicle.tesla.model3",
        },
    )
    state = VehicleState()
    bcm = BCM(state, bridge)
    unlock = bcm.consume_command({
        "ecu": "BCM", "message_type": "command",
        "message_id": "unlock", "data": {"command": "unlock"},
    })
    assert state.doors_locked is False
    assert state.doors_open is False
    assert unlock["carla_door_action"]["succeeded"] is False

    lock = bcm.consume_command({
        "ecu": "BCM", "message_type": "command",
        "message_id": "lock", "data": {"command": "lock"},
    })
    assert state.doors_locked is True
    assert actions == [True, False]
    assert lock["carla_door_action"]["action"] == "close"


def test_bcm_updates_commanded_door_state_only_after_success():
    result = {"succeeded": False, "supported": False, "action": "unsupported"}
    bridge = SimpleNamespace(set_front_left_door=lambda _opened: dict(result))
    state = VehicleState(doors_open=True)
    bcm = BCM(state, bridge)
    bcm.unlock_doors()
    assert state.doors_open is True

    result.update(succeeded=True, supported=True, action="open")
    bcm.unlock_doors()
    assert state.doors_open is True

    result.update(succeeded=False, action="close")
    bcm.lock_doors()
    assert state.doors_locked is True
    assert state.doors_open is True
    bcm.update()
    assert state.doors_open is True

    result.update(succeeded=True, action="close")
    bcm.lock_doors()
    assert state.doors_open is False


def test_dashboard_unlock_then_attack_does_not_repeat_native_open(monkeypatch):
    bridge, vehicle = make_bridge(monkeypatch, True)
    state = VehicleState()
    bcm = BCM(state, bridge)

    def deliver(command, execution_id=None):
        return {"published": True, "consumed": True, "receiver_result": bcm.consume_command({
            "ecu": "BCM", "message_type": "command", "message_id": command,
            "data": {"command": command},
        })}

    runtime = SimpleNamespace(state=state, bcm=bcm, deliver_bcm_command=deliver)
    dashboard_result = bcm.consume_command({
        "ecu": "BCM", "message_type": "command", "message_id": "dashboard-unlock",
        "data": {"command": "unlock"},
    })
    attack_result = UnlockLockAttack.execute(runtime, {}).as_dict()

    assert dashboard_result["carla_door_action"]["native_call_attempted"] is True
    assert attack_result["status"] == "completed"
    assert attack_result["details"]["carla_door_action"]["already_in_requested_state"] is True
    assert attack_result["details"]["carla_door_action"]["native_call_attempted"] is False
    assert vehicle.calls == [("open", "front-left")]
    assert state.doors_locked is False
    assert state.doors_open is True


def test_bcm_lock_and_unlock_reach_native_front_left_bridge_calls(monkeypatch):
    bridge, vehicle = make_bridge(monkeypatch, True)
    state = VehicleState()
    bcm = BCM(state, bridge)

    unlock = bcm.consume_command({
        "ecu": "BCM", "message_type": "command",
        "message_id": "unlock", "data": {"command": "unlock"},
    })
    lock = bcm.consume_command({
        "ecu": "BCM", "message_type": "command",
        "message_id": "lock", "data": {"command": "lock"},
    })

    assert vehicle.calls == [("open", "front-left"), ("close", "front-left")]
    assert unlock["carla_door_action"]["succeeded"] is True
    assert lock["carla_door_action"]["succeeded"] is True
    assert state.doors_locked is True
    assert state.doors_open is False
