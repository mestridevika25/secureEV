from types import SimpleNamespace

from digital_twin.vcu import VCU
from digital_twin.vehicle_state import VehicleState
from network.control_bridge import MQTTControlBridge, PendingCommand
from network.mqtt_config import VCU_CONTROL


def test_runtime_filter_blocks_controls_but_allows_emergency_braking():
    applied_controls = []
    vcu = VCU(
        VehicleState(),
        SimpleNamespace(apply_control=lambda **values: applied_controls.append(values)),
    )
    bridge = MQTTControlBridge(vcu, subscriber=object())
    set_control = {
        "data": {
            "command": "set_control",
            "throttle": 0.5,
            "brake": 0.0,
            "steer": 0.0,
        }
    }
    emergency_brake = {"data": {"command": "emergency_brake"}}

    bridge._queue.put(PendingCommand(VCU_CONTROL, set_control))
    bridge._queue.put(PendingCommand(VCU_CONTROL, emergency_brake))

    processed = bridge.process_pending_commands(
        command_filter=lambda message: (
            message.get("data", {}).get("command") == "emergency_brake"
        )
    )

    assert processed == 2
    assert len(applied_controls) == 1
    assert applied_controls[0]["brake"] == 1.0
    assert bridge.rejected_count == 1
    assert bridge.last_rejection_reason == "command rejected by runtime safety filter"
