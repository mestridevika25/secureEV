"""Camera ECU frame processing for live and deliberately manipulated feeds."""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import time
from typing import Any

from PIL import Image

from digital_twin.base_ecu import BaseECU


@dataclass(frozen=True)
class ProcessedCameraFrame:
    original_pixels: bytes
    jpeg: bytes
    pixels: bytes
    width: int
    height: int
    original_frame_id: int
    original_timestamp: float
    processed_frame_id: int
    processed_timestamp: float
    mode: str
    output_sequence: int


class CameraModule(BaseECU):
    """Consume CARLA BGRA captures, manipulate pixels, then encode to JPEG."""

    VALID_SOURCES = {"live", "replayed"}
    VALID_ATTACK_MODES = {"normal", "blackout", "frozen"}

    def __init__(self, vehicle_state, carla_bridge):
        super().__init__(ecu_id="CAM", vehicle_state=vehicle_state)
        if carla_bridge is None:
            raise ValueError("carla_bridge cannot be None.")
        self.carla_bridge = carla_bridge
        self.last_frame_timestamp: float | None = None
        self.last_frame_size = 0
        self.frame_available = False
        self.frame_sequence = 0
        self.attack_mode = "normal"
        self.feed_status = "live"
        self._last_capture_key: tuple[int, str] | None = None
        self._last_valid: tuple[bytes, int, float, int, int] | None = None
        self._frozen_source: tuple[bytes, int, float, int, int] | None = None
        self._processed: ProcessedCameraFrame | None = None
        self._replay_frame: bytes | None = None
        self.vehicle_state.camera_feed_source = "live"

    def update(self) -> None:
        if self.is_online():
            self.process_latest_capture()

    def process_latest_capture(self) -> ProcessedCameraFrame | None:
        """Process the latest real sensor capture before encoding it."""
        capture = self.carla_bridge.get_camera_capture()
        if capture is None:
            self.frame_available = False
            self._processed = None
            self._last_capture_key = None
            return None

        key = (capture.frame_id, self.attack_mode)
        if key == self._last_capture_key:
            return self._processed

        try:
            source_pixels = Image.frombytes(
                "RGBA", (capture.width, capture.height), capture.raw_data,
                "raw", "BGRA",
            ).convert("RGB").tobytes()
        except Exception:
            self.frame_available = False
            self._processed = None
            return None

        source = (source_pixels, capture.frame_id, capture.timestamp, capture.width, capture.height)
        if self.attack_mode != "frozen":
            self._last_valid = source

        if self.attack_mode == "blackout":
            pixels = bytes(capture.width * capture.height * 3)
            processed_id, processed_timestamp = capture.frame_id, capture.timestamp
        elif self.attack_mode == "frozen":
            if self._frozen_source is None:
                self.frame_available = False
                self._processed = None
                return None
            pixels, processed_id, processed_timestamp, _width, _height = self._frozen_source
            if (_width, _height) != (capture.width, capture.height):
                image = Image.frombytes("RGB", (_width, _height), pixels).resize((capture.width, capture.height))
                pixels = image.tobytes()
            processed_id = int(processed_id)
        else:
            pixels = source_pixels
            processed_id, processed_timestamp = capture.frame_id, capture.timestamp

        try:
            output = BytesIO()
            Image.frombytes("RGB", (capture.width, capture.height), pixels).save(
                output, format="JPEG", quality=55
            )
        except Exception:
            self.frame_available = False
            self._processed = None
            return None

        self.frame_sequence += 1
        self.last_frame_timestamp = capture.timestamp
        self.last_frame_size = len(capture.raw_data)
        self._processed = ProcessedCameraFrame(
            original_pixels=source_pixels, jpeg=output.getvalue(), pixels=pixels,
            width=capture.width, height=capture.height,
            original_frame_id=capture.frame_id,
            original_timestamp=capture.timestamp,
            processed_frame_id=processed_id,
            processed_timestamp=processed_timestamp,
            mode=self.attack_mode,
            output_sequence=self.frame_sequence,
        )
        self._last_capture_key = key
        self.frame_available = True
        return self._processed

    def get_frame(self) -> bytes | None:
        frame = self.process_latest_capture()
        return frame.pixels if frame is not None else None

    def latest_processed_frame(self) -> ProcessedCameraFrame | None:
        return self.process_latest_capture()

    def wait_for_new_frame(self, previous_frame_id: int, timeout: float = 1.5) -> ProcessedCameraFrame | None:
        """Wait briefly for a subsequent sensor callback and process that frame."""
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            capture = self.carla_bridge.get_camera_capture()
            if capture is not None and capture.frame_id != previous_frame_id:
                return self.process_latest_capture()
            time.sleep(0.02)
        return None

    def latest_jpeg_frame(self) -> bytes | None:
        frame = self.process_latest_capture()
        return frame.jpeg if frame is not None else None

    def set_live_source(self) -> None:
        if not self.is_online():
            raise RuntimeError("Camera Module is offline.")
        self.vehicle_state.camera_feed_source = "live"
        self._replay_frame = None
        self.set_feed_attack("normal")

    def set_feed_attack(self, mode: str, frozen_jpeg: bytes | None = None) -> None:
        del frozen_jpeg  # Frozen frames must come from a real prior sensor capture.
        if not self.is_online():
            raise RuntimeError("Camera Module is offline.")
        mode = str(mode).strip().lower()
        if mode not in self.VALID_ATTACK_MODES:
            raise ValueError(f"mode must be one of: {', '.join(sorted(self.VALID_ATTACK_MODES))}.")
        if mode == "frozen":
            self.process_latest_capture()
            if self._last_valid is None:
                raise RuntimeError("No valid CARLA frame is available to freeze.")
            self._frozen_source = self._last_valid
        else:
            self._frozen_source = None
        self.attack_mode = mode
        self.feed_status = {"normal": "live", "blackout": "blackout", "frozen": "stale"}[mode]
        self._last_capture_key = None
        self.process_latest_capture()

    def select_jpeg_frame(self, live_jpeg: bytes | None = None) -> bytes | None:
        del live_jpeg
        return self.latest_jpeg_frame()

    def clear_frame_history(self) -> None:
        self._last_capture_key = None
        self._last_valid = None
        self._frozen_source = None
        self._processed = None
        self.frame_available = False
        self.last_frame_timestamp = None
        self.last_frame_size = 0
        self.frame_sequence = 0

    def frame_metadata(self) -> dict[str, Any]:
        frame = self._processed
        if frame is None:
            return {
                "frame_available": False,
                "original_frame_available": False,
                "processed_frame_available": False,
                "original_frame_id": None,
                "original_timestamp": None,
                "processed_frame_id": None,
                "processed_timestamp": None,
                "attack_mode": self.attack_mode,
            }
        return {
            "frame_available": True,
            "original_frame_available": True,
            "processed_frame_available": True,
            "original_frame_id": frame.original_frame_id,
            "original_timestamp": frame.original_timestamp,
            "processed_frame_id": frame.processed_frame_id,
            "processed_timestamp": frame.processed_timestamp,
            "attack_mode": frame.mode,
            "output_sequence": frame.output_sequence,
            "width": frame.width,
            "height": frame.height,
        }

    def attack_status(self) -> dict[str, Any]:
        return {
            "camera_id": getattr(self.carla_bridge, "camera_view", "rear"),
            "attack_mode": self.attack_mode,
            "feed_status": self.feed_status,
            "frame_available": self.frame_available,
            "frozen_frame_available": self._frozen_source is not None,
            **self.frame_metadata(),
        }

    def set_replay_source(self, frame: bytes) -> None:
        if not self.is_online():
            raise RuntimeError("Camera Module is offline.")
        if not isinstance(frame, (bytes, bytearray)) or not frame:
            raise ValueError("Replay frame must be non-empty bytes or bytearray.")
        self._replay_frame = bytes(frame)
        self.vehicle_state.camera_feed_source = "replayed"

    def clear_replay(self) -> None:
        self.set_live_source()

    def telemetry(self) -> dict:
        data = super().telemetry()
        data.update({
            "camera_feed_source": self.vehicle_state.camera_feed_source,
            "last_frame_timestamp": self.last_frame_timestamp,
            "last_frame_size": self.last_frame_size,
            "frame_sequence": self.frame_sequence,
            **self.attack_status(),
        })
        return data
