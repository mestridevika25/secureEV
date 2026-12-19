from types import SimpleNamespace

import pytest

from blue_team.intrusion_prevention import IntrusionPreventionSystem
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager


def test_intrusion_prevention_starts_in_monitor_mode():
    ips = IntrusionPreventionSystem()

    assert ips.mode == "monitor"
    assert ips.inspect_attack_attempt("unlock_lock") is None


def test_enforce_mode_blocks_controlled_attack_attempt():
    ips = IntrusionPreventionSystem()
    ips.set_mode("enforce")

    decision = ips.inspect_attack_attempt("unlock_lock")

    assert decision is not None
    assert decision["action"] == "BLOCK"
    assert decision["attack_id"] == "unlock_lock"
    assert decision["rule"] == "deny_controlled_attack_scenarios"


@pytest.mark.parametrize("attack_id", sorted(ATTACK_REGISTRY))
def test_enforce_mode_blocks_every_registered_scenario_before_execution(attack_id):
    ips = IntrusionPreventionSystem(mode="enforce")
    runtime = SimpleNamespace(intrusion_prevention=ips)
    manager = AttackExecutionManager()

    try:
        record = manager.start(attack_id, {}, runtime)

        assert record["status"] == "blocked"
        assert record["result"]["details"]["attack_executed"] is False
        assert record["result"]["details"]["state_changed"] is False
        assert record["execution_id"] not in manager._futures
    finally:
        manager._pool.shutdown(wait=True)


def test_intrusion_prevention_rejects_unknown_mode():
    ips = IntrusionPreventionSystem()

    with pytest.raises(ValueError, match="monitor.*enforce"):
        ips.set_mode("disabled")


def test_attack_manager_changes_mode_through_its_launch_lock():
    ips = IntrusionPreventionSystem()
    runtime = SimpleNamespace(intrusion_prevention=ips)
    manager = AttackExecutionManager()

    try:
        assert manager.set_protection_mode(runtime, "enforce") == "enforce"
        assert ips.inspect_attack_attempt("cloud_update") is not None
    finally:
        manager._pool.shutdown(wait=True)


def test_blocked_execution_is_restored_from_persisted_history():
    manager = AttackExecutionManager()

    try:
        manager.restore_history([{
            "execution_id": "blocked-demo",
            "attack_id": "unlock_lock",
            "status": "blocked",
            "result": {"status": "blocked"},
        }])

        record = manager.status("blocked-demo")
        assert record is not None
        assert record["status"] == "blocked"
    finally:
        manager._pool.shutdown(wait=True)
