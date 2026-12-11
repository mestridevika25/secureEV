from digital_twin.ota_manager import OTAManager
from digital_twin.bms import BMS
from digital_twin.vehicle_state import VehicleState
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.ecu_update_threat import ECUUpdateThreatAttack


def test_module_is_registered_for_receiver_side_ecu_target():
    assert ATTACK_REGISTRY["ecu_update_threat"] is ECUUpdateThreatAttack
    assert ECUUpdateThreatAttack.target == "ECU receiver"


def test_tampered_package_changes_only_selected_ecu_update_state():
    ota = OTAManager(VehicleState(battery_soc=80))
    original_vehicle_firmware = ota.vehicle_state.firmware_version

    result = ECUUpdateThreatAttack.execute(
        ota, {"target_ecu": "bcm", "version": "4.2.1-tampered"}
    ).as_dict()

    assert result["status"] == "completed"
    assert result["target"] == "BCM"
    details = result["details"]
    assert details["update_stage"] == "ecu_receiver"
    assert details["package_integrity"] == "tampered"
    assert details["update_state"] == "applied"
    assert details["firmware_before"] == original_vehicle_firmware
    assert details["firmware_after"] == "4.2.1-tampered"
    assert ota.ecu_update_states["BCM"]["firmware_version"] == "4.2.1-tampered"
    assert ota.vehicle_state.firmware_version == original_vehicle_firmware
    assert "VCU" not in ota.ecu_update_states


def test_runtime_bms_consumes_tampered_package_and_owns_resulting_state():
    state = VehicleState(battery_soc=80)
    ota = OTAManager(state)
    bms = BMS(state)
    manager = type("Manager", (), {"ecus": {"BMS": bms}})()
    runtime = type("Runtime", (), {"ota": ota, "manager": manager})()
    result = ECUUpdateThreatAttack.execute(runtime, {"target_ecu": "BMS", "version": "4.2.1-threat"}).as_dict()
    assert result["details"]["package_received"] is True
    assert result["details"]["update_processing_status"] == "processed"
    assert result["details"]["update_state"] == "applied"
    assert bms.telemetry()["firmware_version"] == "4.2.1-threat"
    assert bms.telemetry()["update_state"]["attempted_version"] == "4.2.1-threat"
    assert ota.telemetry()["ecu_update_states"]["BMS"]["firmware_version"] == "4.2.1-threat"


def test_parameters_and_missing_ota_are_rejected():
    for params in ({"target_ecu": "OTA"}, {"version": " "}, None):
        try:
            ECUUpdateThreatAttack.validate(params)
            assert False, "invalid parameters should be rejected"
        except ValueError:
            pass
    try:
        ECUUpdateThreatAttack.execute(None, {})
        assert False, "missing OTA should be rejected"
    except RuntimeError:
        pass


def test_execution_manager_records_ecu_attack_result_and_events():
    events = []
    manager = AttackExecutionManager(events.append)
    runtime = type("Runtime", (), {"ota": OTAManager(VehicleState(battery_soc=80))})()
    started = manager.start(
        "ecu_update_threat", {"target_ecu": "TCU"}, runtime
    )
    manager._futures[started["execution_id"]].result(timeout=2)
    completed = manager.status(started["execution_id"])
    assert completed["status"] == "completed"
    assert completed["result"]["details"]["target_ecu"] == "TCU"
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    manager._pool.shutdown(wait=True)
