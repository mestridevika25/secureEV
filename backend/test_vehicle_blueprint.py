from types import SimpleNamespace

from backend import runtime as runtime_module
from backend.runtime import SecureEVRuntime
from network.mqtt_config import VEHICLE_ID
from simulation.carla_bridge import DEFAULT_VEHICLE_BLUEPRINT


def test_runtime_requests_one_charger_actor_without_blueprint_fallback(monkeypatch):
    spawned = []

    class FakeBridge:
        def __init__(self, **_kwargs):
            self.vehicle = None
            self.cleaned_up = False

        def spawn_vehicle(self, blueprint_id, spawn_index=0):
            spawned.append((blueprint_id, spawn_index))
            self.vehicle = SimpleNamespace(type_id=blueprint_id, id=91)
            return self.vehicle

        def set_autopilot(self, _enabled):
            pass

        def cleanup(self):
            self.cleaned_up = True

    class OfflinePublisher:
        def __init__(self, **_kwargs):
            pass

        def connect(self):
            return False

        def disconnect(self):
            pass

    monkeypatch.setattr(runtime_module, "CarlaBridge", FakeBridge)
    monkeypatch.setattr(runtime_module, "MQTTPublisher", OfflinePublisher)
    runtime = SecureEVRuntime()
    runtime.camera_enabled = False
    runtime.autonomous_by_default = False

    ok, message = runtime.start()

    assert ok is False
    assert "MQTT broker is unavailable" in message
    assert spawned == [(DEFAULT_VEHICLE_BLUEPRINT, 0)]
    assert runtime.start_error == message
    assert VEHICLE_ID == "SEV-001"


def test_runtime_status_exposes_actual_carla_vehicle_and_door_support():
    runtime = SecureEVRuntime()
    runtime.bridge = SimpleNamespace(
        get_vehicle_status=lambda: {
            "spawned": True,
            "actor_id": 91,
            "type_id": DEFAULT_VEHICLE_BLUEPRINT,
            "door_animation_supported": True,
        },
        get_autonomy_status=lambda: {"enabled": False, "mode": "MANUAL"},
    )

    status = runtime.get_runtime_status()

    assert status["vehicle_id"] == VEHICLE_ID == "SEV-001"
    assert status["carla_vehicle"]["spawned"] is True
    assert status["carla_vehicle"]["actor_id"] == 91
    assert status["carla_vehicle"]["type_id"] == DEFAULT_VEHICLE_BLUEPRINT
    assert status["carla_vehicle"]["door_animation_supported"] is True


def test_runtime_preserves_charger_spawn_error_without_fallback(monkeypatch):
    attempted = []
    spawn_error = "CARLA spawn failed: requested transform is occupied"

    class FailingBridge:
        def __init__(self, **_kwargs):
            self.vehicle = None

        def spawn_vehicle(self, blueprint_id, spawn_index=0):
            attempted.append((blueprint_id, spawn_index))
            raise RuntimeError(spawn_error)

        def cleanup(self):
            pass

    monkeypatch.setattr(runtime_module, "CarlaBridge", FailingBridge)
    runtime = SecureEVRuntime()
    runtime.camera_enabled = False

    ok, message = runtime.start()

    assert ok is False
    assert message == spawn_error
    assert runtime.start_error == spawn_error
    assert attempted == [(DEFAULT_VEHICLE_BLUEPRINT, 0)]
