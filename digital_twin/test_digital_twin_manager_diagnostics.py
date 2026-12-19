import pytest

from digital_twin.base_ecu import BaseECU
from digital_twin.digital_twin_manager import DigitalTwinManager
from digital_twin.vehicle_state import VehicleState


class FailingECU(BaseECU):
    def __init__(self, vehicle_state):
        super().__init__("FAILING", vehicle_state)

    def update(self) -> None:
        raise RuntimeError("test ECU failure")


def test_manager_status_identifies_ecu_that_failed_during_tick():
    manager = DigitalTwinManager(VehicleState())
    manager.register_ecu(FailingECU(manager.vehicle_state))

    with pytest.raises(RuntimeError, match="test ECU failure"):
        manager.tick()

    status = manager.status()
    assert status["current_ecu"] == "FAILING"
    assert status["tick_count"] == 0
