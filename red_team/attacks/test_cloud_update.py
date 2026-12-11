import hashlib

from digital_twin.ota_manager import OTAManager
from digital_twin.bms import BMS
from digital_twin.vehicle_state import VehicleState
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.cloud_update import CloudUpdateAttack


def test_cloud_attack_is_registered_and_targets_ota():
    assert ATTACK_REGISTRY["cloud_update"] is CloudUpdateAttack
    assert CloudUpdateAttack.target == "OTA"


def test_cloud_attack_requires_runtime_receiver_path():
    state = VehicleState(battery_soc=80)
    ota = OTAManager(state)
    try:
        CloudUpdateAttack.execute(ota, {"version": "9.9.9-demo"})
        assert False, "attack without the BMS receiver must not report completion"
    except RuntimeError:
        pass


def test_local_cloud_distribution_reaches_ota_and_bms_receiver_without_installing():
    state = VehicleState(battery_soc=80)
    ota = OTAManager(state)
    bms = BMS(state)
    runtime = type("Runtime", (), {"ota": ota, "bms": bms})()
    result = CloudUpdateAttack.execute(runtime, {"version": "9.9.9-local"}).as_dict()
    assert result["status"] == "completed"
    assert result["details"]["package_hash"]
    assert ota.update_state == "rejected"
    receiver = bms.telemetry()["update_state"]
    assert receiver["package_received"] is True
    assert receiver["resulting_update_state"] == "rejected_by_ota"
    assert receiver["firmware_version"] == "1.0.0"
    details = result["details"]
    assert details["package_generated"] is True
    assert details["delivery_confirmed"] is True
    assert details["ota_received"] is True
    assert details["staged"] is True
    assert details["signature_validation_performed"] is True
    assert details["rejection_reason"] == "Firmware signature validation failed."
    assert details["bms_received"] is True
    assert details["bms_rejection_recorded"] is True
    assert details["outcome"] == "REJECTED"
    assert details["package_hash"] == hashlib.sha256(
        b"SecureEV simulated tampered cloud package for 9.9.9-local"
    ).hexdigest()
    assert details["ota_evidence"]["receiver"] == "OTA"
    assert details["bms_evidence"]["package_id"] == details["package_id"]
    assert details["firmware_before"] == details["firmware_after"]


def test_cloud_execution_ids_are_unique_and_evidence_has_package_identity():
    state = VehicleState(battery_soc=80)
    runtime = type("Runtime", (), {"ota": OTAManager(state), "bms": BMS(state)})()
    manager = AttackExecutionManager()
    ids = []
    try:
        for _ in range(2):
            started = manager.start("cloud_update", {}, runtime)
            ids.append(started["execution_id"])
            manager._futures[started["execution_id"]].result(timeout=2)
            evidence = manager.status(started["execution_id"])["result"]["details"]
            assert evidence["execution_id"] == started["execution_id"]
            assert evidence["package_id"]
            assert evidence["package_version"] == "9.9.9-tampered"
            assert evidence["started_at"] <= evidence["completed_at"]
            assert evidence["target_vehicle"] == "SecureEV"
            assert evidence["target_ecu"] == "OTA"
            assert evidence["outcome"] == "REJECTED"
        assert len(set(ids)) == 2
    finally:
        manager._pool.shutdown(wait=True)


def test_cloud_attack_validates_parameters_and_reports_missing_ota():
    try:
        CloudUpdateAttack.validate({"version": " "})
        assert False, "blank version should be rejected"
    except ValueError:
        pass
    try:
        CloudUpdateAttack.execute(None, {})
        assert False, "missing OTA should be rejected"
    except RuntimeError:
        pass


def test_manager_records_running_and_completed_execution_events():
    events = []
    manager = AttackExecutionManager(events.append)
    state = VehicleState(battery_soc=80)
    runtime = type("Runtime", (), {"ota": OTAManager(state), "bms": BMS(state)})()
    started = manager.start("cloud_update", {}, runtime)
    assert started["status"] == "running"
    execution_id = started["execution_id"]
    future = manager._futures[execution_id]
    future.result(timeout=2)
    status = manager.status(execution_id)
    assert status["status"] == "completed"
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    try:
        manager.start("unlisted", {}, runtime)
        assert False, "unknown attack ID should be rejected"
    except ValueError:
        pass
    manager._pool.shutdown(wait=True)
