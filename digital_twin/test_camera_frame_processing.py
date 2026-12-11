from io import BytesIO
from threading import Lock
from types import SimpleNamespace

from PIL import Image
import pytest

from backend.runtime import SecureEVRuntime
from digital_twin.camera_module import CameraModule
from digital_twin.vehicle_state import VehicleState
from simulation import carla_bridge as carla_bridge_module
from simulation.carla_bridge import CameraCapture, CarlaBridge


class CaptureBridge:
    camera_view = "rear"

    def __init__(self, capture=None):
        self.capture = capture
        self.camera = object()

    def get_camera_capture(self):
        return self.capture


def raw_bgra(color, width=2, height=2):
    red, green, blue = color
    return bytes((blue, green, red, 255)) * width * height


def capture(frame_id, color, timestamp=None):
    return CameraCapture(raw_bgra(color), frame_id, float(timestamp or frame_id), 2, 2)


def pixel_rows(jpeg):
    return list(Image.open(BytesIO(jpeg)).convert("RGB").get_flattened_data())


def test_carla_bridge_attaches_relative_rear_sensor_and_stops_it(monkeypatch):
    class Blueprint:
        def __init__(self):
            self.attributes = {}

        def set_attribute(self, name, value):
            self.attributes[name] = value

    class Sensor:
        def __init__(self):
            self.callback = None
            self.stopped = False
            self.destroyed = False

        def listen(self, callback):
            self.callback = callback

        def stop(self):
            self.stopped = True

        def destroy(self):
            self.destroyed = True

    class BlueprintLibrary:
        def __init__(self):
            self.blueprint = Blueprint()

        def find(self, _name):
            return self.blueprint

    class World:
        def __init__(self):
            self.library = BlueprintLibrary()
            self.sensor = Sensor()
            self.transform = None

        def get_blueprint_library(self):
            return self.library

        def spawn_actor(self, blueprint, transform, attach_to):
            self.transform = transform
            self.attach_to = attach_to
            return self.sensor

    class FakeCarla:
        class Location:
            def __init__(self, **kwargs):
                self.__dict__.update(kwargs)

        class Rotation:
            def __init__(self, **kwargs):
                self.__dict__.update(kwargs)

        class Transform:
            def __init__(self, location, rotation):
                self.location, self.rotation = location, rotation

    monkeypatch.setattr(carla_bridge_module, "carla", FakeCarla)
    bridge = CarlaBridge.__new__(CarlaBridge)
    bridge.vehicle = object()
    bridge.world = World()
    bridge.camera = None
    bridge.camera_frame = None
    bridge.camera_jpeg = None
    bridge.camera_frame_id = None
    bridge.camera_timestamp = None
    bridge.camera_width = 320
    bridge.camera_height = 180
    bridge.camera_view = "front"
    bridge._camera_lock = Lock()

    sensor = bridge.attach_rgb_camera(view="rear", width=320, height=180)
    assert bridge.camera_view == "rear"
    assert bridge.world.transform.location.x == -1.5
    assert bridge.world.transform.rotation.yaw == 180.0
    assert bridge.world.attach_to is bridge.vehicle
    assert bridge.world.library.blueprint.attributes["sensor_tick"] == "0.2"
    bridge.disable_rgb_camera()
    assert sensor.stopped and sensor.destroyed
    assert bridge.get_camera_capture() is None


def test_camera_callback_keeps_original_frame_id_timestamp_and_pixels():
    bridge = CarlaBridge.__new__(CarlaBridge)
    bridge.camera_frame = None
    bridge.camera_jpeg = None
    bridge.camera_frame_id = None
    bridge.camera_timestamp = None
    bridge.camera_width = 0
    bridge.camera_height = 0
    bridge._camera_lock = Lock()
    bridge._camera_callback(SimpleNamespace(raw_data=raw_bgra((20, 40, 60)), frame=41, timestamp=12.5, width=2, height=2))
    frame = bridge.get_camera_capture()
    assert frame.frame_id == 41
    assert frame.timestamp == 12.5
    assert frame.raw_data == raw_bgra((20, 40, 60))
    assert bridge.camera_jpeg is None  # Encoding is deferred until after attack processing.


def test_normal_mode_passes_original_pixels_through():
    camera = CameraModule(VehicleState(), CaptureBridge(capture(7, (220, 30, 10))))
    frame = camera.latest_processed_frame()
    assert frame.original_pixels == bytes((220, 30, 10)) * 4
    assert frame.pixels == bytes((220, 30, 10)) * 4
    assert frame.original_frame_id == frame.processed_frame_id == 7
    assert frame.mode == "normal"


def test_blackout_replaces_actual_input_pixels_with_black_and_encodes_them():
    camera = CameraModule(VehicleState(), CaptureBridge(capture(8, (220, 30, 10))))
    camera.latest_processed_frame()
    camera.set_feed_attack("blackout")
    frame = camera.latest_processed_frame()
    assert frame.mode == "blackout"
    assert frame.original_pixels == bytes((220, 30, 10)) * 4
    assert frame.pixels == bytes(2 * 2 * 3)
    assert max(max(pixel) for pixel in pixel_rows(frame.jpeg)) <= 2
    assert frame.original_frame_id == frame.processed_frame_id == 8


def test_frozen_mode_reuses_last_real_frame_while_tracking_new_input():
    bridge = CaptureBridge(capture(10, (240, 10, 10), 10.0))
    camera = CameraModule(VehicleState(), bridge)
    first = camera.latest_processed_frame()
    camera.set_feed_attack("frozen")
    bridge.capture = capture(11, (10, 10, 240), 11.0)
    frozen = camera.latest_processed_frame()
    assert frozen.pixels == first.pixels
    assert frozen.original_frame_id == 11
    assert frozen.processed_frame_id == 10
    assert frozen.original_timestamp == 11.0
    assert frozen.processed_timestamp == 10.0


def test_camera_stream_emits_processed_frame_and_per_frame_evidence():
    runtime = SecureEVRuntime()
    bridge = CaptureBridge(capture(13, (200, 20, 10), 13.25))
    runtime.bridge = bridge
    runtime.camera = CameraModule(VehicleState(), bridge)
    runtime.running = True
    runtime._stop_event.clear()
    runtime.camera.set_feed_attack("blackout")

    stream = runtime.camera_mjpeg_stream(interval=0)
    part = next(stream)
    assert b"X-Camera-Mode: blackout\r\n" in part
    assert b"X-Original-Frame-ID: 13\r\n" in part
    assert b"X-Processed-Frame-ID: 13\r\n" in part
    body = part.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0]
    assert max(max(pixel) for pixel in pixel_rows(body)) <= 2
    runtime.running = False
    with pytest.raises(StopIteration):
        next(stream)


def test_missing_sensor_frame_stays_unavailable():
    runtime = SecureEVRuntime()
    runtime.running = True
    runtime.bridge = CaptureBridge(None)
    runtime.camera = CameraModule(VehicleState(), runtime.bridge)
    assert runtime.get_camera_jpeg() is None
    assert runtime.camera_status()["frame_available"] is False
    runtime.running = False
