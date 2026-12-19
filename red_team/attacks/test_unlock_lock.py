from digital_twin.bcm import BCM
from digital_twin.vehicle_state import VehicleState
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.unlock_lock import UnlockLockAttack


def make_runtime(locked=True):
    state = VehicleState(battery_soc=80, doors_locked=locked)
    bcm = BCM(state)
    runtime = type("Runtime", (), {"state": state, "bcm": bcm})()

    def deliver(command, execution_id=None):
        message = {"ecu": "BCM", "message_type": "command", "message_id": "unit-command", "data": {"command": command}}
        return {"published": True, "consumed": True, "receiver_result": bcm.consume_command(message)}

    runtime.deliver_bcm_command = deliver
    return runtime


def test_module_is_registered_for_bcm():
    assert ATTACK_REGISTRY["unlock_lock"] is UnlockLockAttack
    assert UnlockLockAttack.target == "BCM"


def test_unauthorized_unlock_changes_shared_vehicle_state():
    runtime = make_runtime(locked=True)
    result = UnlockLockAttack.execute(runtime, {}).as_dict()

    assert result["status"] == "completed"
    assert result["target"] == "BCM"
    assert result["details"]["command"] == "unlock"
    assert result["details"]["doors_locked_before"] is True
    assert result["details"]["doors_locked_after"] is False
    assert result["details"]["carla_door_action"]["supported"] is None
    assert result["details"]["carla_door_action_succeeded"] is False
    assert runtime.state.doors_locked is False


def test_unauthorized_lock_uses_bcm_command():
    runtime = make_runtime(locked=False)
    result = UnlockLockAttack.execute(runtime, {"action": "lock"}).as_dict()
    assert result["details"]["doors_locked_before"] is False
    assert result["details"]["doors_locked_after"] is True
    assert runtime.state.doors_locked is True


def test_invalid_action_and_missing_bcm_fail_clearly():
    try:
        UnlockLockAttack.validate({"action": "open"})
        assert False, "invalid action should be rejected"
    except ValueError:
        pass
    try:
        UnlockLockAttack.execute(None, {})
        assert False, "missing runtime should be rejected"
    except RuntimeError as exc:
        assert "BCM" in str(exc)


def test_bcm_command_receiver_changes_authoritative_state():
    runtime = make_runtime()
    message = {"ecu": "BCM", "message_type": "command", "message_id": "m-1", "data": {"command": "unlock"}}
    result = runtime.bcm.consume_command(message)
    assert result["processed"] is True
    assert result["message_id"] == "m-1"
    assert runtime.bcm.telemetry()["doors_locked"] is False


def test_manager_executes_runtime_context_and_publishes_events():
    events = []
    manager = AttackExecutionManager(events.append)
    runtime = make_runtime()
    started = manager.start("unlock_lock", {}, runtime)
    manager._futures[started["execution_id"]].result(timeout=2)
    completed = manager.status(started["execution_id"])
    assert completed["status"] == "completed"
    assert runtime.state.doors_locked is False
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    manager._pool.shutdown(wait=True)
