from io import BytesIO
from types import SimpleNamespace

from PIL import Image

from digital_twin.camera_module import CameraModule
from digital_twin.vehicle_state import VehicleState
from red_team.attack_manager import ATTACK_REGISTRY, AttackExecutionManager
from red_team.attacks.dashcam_rear_camera import DashCamRearCameraAttack
from simulation.carla_bridge import CameraCapture


def raw_bgra(red, green, blue):
    return bytes((blue, green, red, 255)) * 4


def make_runtime(frames=("red",)):
    state = VehicleState(battery_soc=80)
    captures = {
        "red": CameraCapture(raw_bgra(240, 0, 0), 1, 1.0, 2, 2),
        "blue": CameraCapture(raw_bgra(0, 0, 240), 2, 2.0, 2, 2),
    }
    selected = list(frames)
    reads = {"count": 0}

    def read_capture():
        reads["count"] += 1
        if not selected:
            return None
        # The frozen attack sees one last frame during setup, then a new real
        # sensor frame arrives so the attack can prove that it held the old one.
        index = min(max(0, reads["count"] - 4), len(selected) - 1)
        return captures[selected[index]]

    bridge = SimpleNamespace(camera=object(), camera_view="rear", get_camera_capture=read_capture)
    camera = CameraModule(state, bridge)
    runtime = SimpleNamespace(state=state, camera=camera, running=True, bridge=bridge)
    runtime.get_camera_jpeg = camera.latest_jpeg_frame
    return runtime


def test_attack_is_registered_and_targets_camera_ecu():
    assert ATTACK_REGISTRY["dashcam_rear_camera"] is DashCamRearCameraAttack
    assert DashCamRearCameraAttack.target == "CAM"


def test_blackout_processes_real_frame_into_black_pixels():
    runtime = make_runtime()
    result = DashCamRearCameraAttack.execute(runtime, {"mode": "blackout"}).as_dict()
    assert result["status"] == "completed"
    assert result["target"] == "CAM"
    assert result["details"]["manipulation_applied"] is True
    assert result["details"]["frame_available"] is True
    assert result["details"]["original_frame_id"] == result["details"]["processed_frame_id"]
    frame = Image.open(BytesIO(runtime.get_camera_jpeg())).convert("RGB")
    assert max(max(pixel) for pixel in frame.get_flattened_data()) <= 2


def test_frozen_attack_reuses_previous_real_frame_and_reports_both_ids():
    runtime = make_runtime(frames=("red", "blue"))
    result = DashCamRearCameraAttack.execute(runtime, {"mode": "frozen"}).as_dict()
    details = result["details"]
    assert result["status"] == "completed"
    assert details["manipulation_applied"] is True
    assert details["processed_frame_id"] != details["original_frame_id"]
    frame = Image.open(BytesIO(runtime.get_camera_jpeg())).convert("RGB")
    red, green, blue = frame.getpixel((0, 0))
    assert red > 220 and blue < 30 and green < 30


def test_missing_camera_or_frame_does_not_claim_success():
    runtime = make_runtime(frames=())
    try:
        DashCamRearCameraAttack.execute(runtime, {"mode": "blackout"})
        assert False, "attack must require an actual rear sensor frame"
    except RuntimeError as exc:
        assert "frame" in str(exc).lower()
    runtime.bridge.camera = None
    try:
        DashCamRearCameraAttack.execute(runtime, {"mode": "blackout"})
        assert False, "attack must require the rear-facing CARLA sensor"
    except RuntimeError as exc:
        assert "rear" in str(exc).lower()


def test_invalid_mode_and_manager_execution():
    try:
        DashCamRearCameraAttack.validate({"mode": "spoofed"})
        assert False, "unsupported mode should be rejected"
    except ValueError:
        pass
    events = []
    manager = AttackExecutionManager(events.append)
    runtime = make_runtime()
    started = manager.start("dashcam_rear_camera", {"mode": "blackout"}, runtime)
    manager._futures[started["execution_id"]].result(timeout=2)
    completed = manager.status(started["execution_id"])
    assert completed["status"] == "completed"
    assert completed["result"]["details"]["camera_id"] == "rear"
    assert [event["execution"]["status"] for event in events] == ["running", "completed"]
    manager._pool.shutdown(wait=True)
