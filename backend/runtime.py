"""Live SecureEV runtime adapter used by the FastAPI application.

The runtime connects the existing CARLA, Digital Twin, MQTT, Red Team and Blue
Team modules to the Person 2 application layer.  CARLA access remains isolated
behind ``simulation.carla_bridge.CarlaBridge``.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from typing import Any, Callable, Iterator

from blue_team.ground_truth_validator import GroundTruthValidator
from blue_team.response_engine import ResponseEngine
from blue_team.runtime_response import RuntimeResponseCoordinator
from blue_team.security_gateway import SecurityGateway
from digital_twin.acu import ACU
from digital_twin.bcm import BCM
from digital_twin.bms import BMS
from digital_twin.camera_module import CameraModule
from digital_twin.charging_controller import ChargingController
from digital_twin.cloud_update_source import LocalCloudUpdateSource
from digital_twin.digital_twin_manager import DigitalTwinManager
from digital_twin.mcu import MCU
from digital_twin.ota_manager import OTAManager
from digital_twin.tcu import TCU
from digital_twin.vcu import VCU
from digital_twin.vehicle_state import VehicleState
from network.control_bridge import MQTTControlBridge
from network.control_schema import create_vcu_control_message
from network.ecu_telemetry_bridge import ECUTelemetryBridge
from network.message_schema import create_message
from network.mqtt_config import (
    ACU_TELEMETRY,
    BMS_TELEMETRY,
    BCM_TELEMETRY,
    BCM_COMMAND,
    CAMERA_TELEMETRY,
    CHARGING_TELEMETRY,
    MCU_TELEMETRY,
    OTA_TELEMETRY,
    TCU_TELEMETRY,
    VCU_TELEMETRY,
    VEHICLE_ID,
)
from network.publisher import MQTTPublisher
from network.subscriber import MQTTSubscriber
from red_team.control_injection import ControlInjectionAttacker
from red_team.data_spoofing import DataSpoofingAttacker
from simulation.carla_bridge import DEFAULT_VEHICLE_BLUEPRINT, CarlaBridge

ECU_TOPICS = {
    "VCU": VCU_TELEMETRY,
    "BMS": BMS_TELEMETRY,
    "BCM": BCM_TELEMETRY,
    "MCU": MCU_TELEMETRY,
    "TCU": TCU_TELEMETRY,
    "ACU": ACU_TELEMETRY,
    "CHG": CHARGING_TELEMETRY,
    "CAM": CAMERA_TELEMETRY,
    "OTA": OTA_TELEMETRY,
}

VALIDATED_TELEMETRY_ECUS = {"VCU", "BMS", "TCU"}

CAMERA_ENABLED_BY_DEFAULT = os.getenv("SECUREEV_ENABLE_CAMERA", "0").strip().lower() in {"1", "true", "yes", "on"}
AUTONOMOUS_BY_DEFAULT = os.getenv("SECUREEV_AUTONOMOUS_DEFAULT", "1").strip().lower() in {"1", "true", "yes", "on"}
AUTONOMOUS_TARGET_SPEED_KMH = float(os.getenv("SECUREEV_AUTONOMOUS_SPEED_KMH", "28"))


class SecureEVRuntime:
    """Own one live SecureEV CARLA/digital-twin session."""

    def __init__(
        self,
        event_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.event_callback = event_callback
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.running = False
        self.start_error: str | None = None
        self.started_at: float | None = None
        self.last_loop_time: float | None = None

        self.bridge: CarlaBridge | None = None
        self.state: VehicleState | None = None
        self.manager: DigitalTwinManager | None = None
        self.vcu: VCU | None = None
        self.bms: BMS | None = None
        self.bcm: BCM | None = None
        self.mcu: MCU | None = None
        self.tcu: TCU | None = None
        self.acu: ACU | None = None
        self.charging: ChargingController | None = None
        self.camera: CameraModule | None = None
        self.ota: OTAManager | None = None
        self.cloud_update_source = LocalCloudUpdateSource()
        self.camera_enabled = CAMERA_ENABLED_BY_DEFAULT
        self.autonomous_by_default = AUTONOMOUS_BY_DEFAULT
        self.autonomous_target_speed_kmh = max(5.0, min(60.0, AUTONOMOUS_TARGET_SPEED_KMH))

        self.publisher: MQTTPublisher | None = None
        self.telemetry_bridge: ECUTelemetryBridge | None = None
        self.control_subscriber: MQTTSubscriber | None = None
        self.control_bridge: MQTTControlBridge | None = None
        self.telemetry_subscriber: MQTTSubscriber | None = None
        self.control_sequence = 0

        self.security_gateway: SecurityGateway | None = None
        self.response_engine: ResponseEngine | None = None
        self.runtime_response: RuntimeResponseCoordinator | None = None
        self.ground_truth_validator = GroundTruthValidator()

        self.control_attacker: ControlInjectionAttacker | None = None
        self.data_attacker: DataSpoofingAttacker | None = None
        self._receiver_lock = threading.RLock()
        self._receiver_waiters: dict[str, tuple[threading.Event, dict[str, Any] | None]] = {}

    def start(self) -> tuple[bool, str]:
        with self._lock:
            if self.running:
                return True, "SecureEV runtime is already running."
            self.start_error = None
            self.camera_enabled = CAMERA_ENABLED_BY_DEFAULT
            self._stop_event.clear()

        bridge: CarlaBridge | None = None
        publisher: MQTTPublisher | None = None
        control_subscriber: MQTTSubscriber | None = None
        telemetry_subscriber: MQTTSubscriber | None = None

        try:
            bridge = CarlaBridge(host="localhost", port=2000, timeout=10.0)
            bridge.spawn_vehicle(DEFAULT_VEHICLE_BLUEPRINT, spawn_index=0)
            bridge.set_autopilot(False)
            # CARLA RGB sensors can materially increase GPU pressure on some
            # Windows systems. Keep the core SecureEV runtime stable by making
            # the camera opt-in; it can be enabled from the dashboard.
            if self.camera_enabled:
                bridge.attach_rgb_camera(width=320, height=180, fov=90.0, view="rear")

            state = VehicleState(battery_soc=80.0)
            vcu = VCU(state, bridge)
            charging = ChargingController(state, charging_power_kw=11.0)
            bms = BMS(state, vcu=vcu, charging_controller=charging)
            bcm = BCM(state, carla_bridge=bridge)
            mcu = MCU(state, vcu=vcu)
            tcu = TCU(state, bridge)
            acu = ACU(state)
            camera = CameraModule(state, bridge)
            ota = OTAManager(state)

            # Keep the established 10 Hz Digital Twin timing.  The spectator
            # is smoothed independently, so increasing the ECU rate is not
            # required just to make the visual follow camera stable.
            manager = DigitalTwinManager(vehicle_state=state, tick_rate_hz=10.0)
            for ecu in (vcu, bms, bcm, mcu, tcu, acu, charging, camera, ota):
                manager.register_ecu(ecu)

            # Default to an autonomous urban patrol. This gives the demo a
            # moving, road-following EV without requiring manual input.
            if self.autonomous_by_default:
                acu.enable_autonomous_mode(self.autonomous_target_speed_kmh)
                bridge.start_autonomous_patrol(self.autonomous_target_speed_kmh)

            publisher = MQTTPublisher(client_id=f"secureev-backend-{uuid.uuid4().hex[:8]}")
            if not publisher.connect():
                raise RuntimeError(
                    "MQTT broker is unavailable at localhost:1883. "
                    "Start Mosquitto before starting the live runtime."
                )

            telemetry_bridge = ECUTelemetryBridge(publisher=publisher, vehicle_id=VEHICLE_ID)
            security_gateway = SecurityGateway(
                expected_vehicle_id=VEHICLE_ID,
                alert_handler=self._on_security_event,
            )
            response_engine = ResponseEngine(vcu=vcu)
            runtime_response = RuntimeResponseCoordinator(response_engine)

            control_subscriber = MQTTSubscriber(
                client_id=f"secureev-backend-control-{uuid.uuid4().hex[:8]}",
                verbose=False,
            )
            control_bridge = MQTTControlBridge(
                vcu=vcu,
                subscriber=control_subscriber,
                vehicle_id=VEHICLE_ID,
                security_gateway=security_gateway,
            )
            if not control_bridge.start():
                raise RuntimeError("Failed to start the protected MQTT control bridge.")

            telemetry_subscriber = MQTTSubscriber(
                client_id=f"secureev-backend-telemetry-{uuid.uuid4().hex[:8]}",
                message_handler=self._on_telemetry_message,
                verbose=False,
            )
            if not telemetry_subscriber.connect():
                raise RuntimeError("Failed to start the MQTT telemetry observer.")

            for topic in ECU_TOPICS.values():
                if not telemetry_subscriber.subscribe(topic, qos=1):
                    raise RuntimeError(f"Failed to subscribe to telemetry topic: {topic}")
            if not telemetry_subscriber.subscribe(BCM_COMMAND, qos=1):
                raise RuntimeError(f"Failed to subscribe to command topic: {BCM_COMMAND}")

            self._bind_runtime(
                bridge=bridge,
                state=state,
                manager=manager,
                vcu=vcu,
                bms=bms,
                bcm=bcm,
                mcu=mcu,
                tcu=tcu,
                acu=acu,
                charging=charging,
                camera=camera,
                ota=ota,
                publisher=publisher,
                telemetry_bridge=telemetry_bridge,
                control_subscriber=control_subscriber,
                control_bridge=control_bridge,
                telemetry_subscriber=telemetry_subscriber,
                security_gateway=security_gateway,
                response_engine=response_engine,
                runtime_response=runtime_response,
            )
            self.control_attacker = ControlInjectionAttacker(publisher=publisher)
            self.data_attacker = DataSpoofingAttacker(publisher=publisher)

            self._thread = threading.Thread(
                target=self._run_loop,
                name="secureev-runtime",
                daemon=True,
            )
            with self._lock:
                self.running = True
                self.started_at = time.time()
                self.last_loop_time = None
                self._thread.start()

            self._emit({"type": "runtime", "event": "started", "timestamp": time.time()})
            return True, "SecureEV runtime started."
        except Exception as exc:
            for subscriber in (telemetry_subscriber, control_subscriber):
                if subscriber is not None:
                    try:
                        subscriber.disconnect()
                    except Exception:
                        pass
            if publisher is not None:
                try:
                    publisher.disconnect()
                except Exception:
                    pass
            if bridge is not None:
                try:
                    bridge.cleanup()
                except Exception:
                    pass
            with self._lock:
                self.running = False
                self.start_error = str(exc)
            return False, str(exc)

    def stop(self) -> tuple[bool, str]:
        with self._lock:
            if not self.running:
                return True, "SecureEV runtime is already stopped."
            self.running = False
            self._stop_event.set()

        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)

        for subscriber in (self.telemetry_subscriber, self.control_subscriber):
            if subscriber is not None:
                try:
                    subscriber.disconnect()
                except Exception:
                    pass
        if self.publisher is not None:
            try:
                self.publisher.disconnect()
            except Exception:
                pass
        if self.bridge is not None:
            try:
                self.bridge.cleanup()
            except Exception:
                pass

        self._thread = None
        self._emit({"type": "runtime", "event": "stopped", "timestamp": time.time()})
        return True, "SecureEV runtime stopped."

    def recover(self, spawn_index: int = 0) -> tuple[bool, str]:
        """Return the simulated vehicle/security state to a safe baseline."""
        if not self.running:
            raise RuntimeError("Start the SecureEV runtime before recovery.")
        if self.bridge is None or self.bridge.vehicle is None:
            raise RuntimeError("No active CARLA vehicle is available for recovery.")

        self.bridge.reset_vehicle(spawn_index=spawn_index)
        if self.autonomous_by_default and self.acu is not None:
            self.acu.enable_autonomous_mode(self.autonomous_target_speed_kmh)
            self.bridge.start_autonomous_patrol(self.autonomous_target_speed_kmh)
        elif self.acu is not None:
            self.acu.disable_autonomous_mode()
        if self.camera is not None:
            try:
                self.camera.set_live_source()
            except Exception:
                pass
        if self.response_engine is not None:
            self.response_engine.clear_runtime_state()
        if self.runtime_response is not None:
            self.runtime_response.handled_findings = 0
            self.runtime_response.detected_findings = 0

        self._emit(
            {
                "type": "recovery",
                "event": "completed",
                "status": "RECOVERED",
                "vehicle_id": VEHICLE_ID,
                "timestamp": time.time(),
            }
        )
        return True, "SecureEV recovered to the safe baseline."

    def _bind_runtime(self, **objects: Any) -> None:
        for name, value in objects.items():
            setattr(self, name, value)

    def _run_loop(self) -> None:
        assert self.manager is not None
        assert self.telemetry_bridge is not None
        assert self.control_bridge is not None

        # Keep ECU simulation/telemetry at the established 10 Hz, while
        # running control processing and spectator updates at 30 Hz.  This
        # prevents the spectator from visibly jumping between 10 Hz frames.
        twin_interval = 1.0 / self.manager.tick_rate_hz
        loop_interval = 1.0 / 30.0
        next_twin_tick = time.monotonic()

        while not self._stop_event.is_set():
            started = time.monotonic()
            try:
                now = time.monotonic()

                # Process newly-arrived commands on every high-rate loop so
                # dashboard controls remain responsive.
                self.control_bridge.process_pending_commands(max_commands=20)

                # Digital-twin ECU updates and MQTT telemetry remain at 10 Hz.
                if now >= next_twin_tick:
                    telemetry = self.manager.tick()
                    next_twin_tick += twin_interval
                    if next_twin_tick <= now:
                        next_twin_tick = now + twin_interval

                    for ecu_id, data in telemetry.items():
                        topic = ECU_TOPICS.get(ecu_id)
                        if topic is None:
                            continue
                        try:
                            self.telemetry_bridge.publish_telemetry(
                                ecu_id=ecu_id,
                                topic=topic,
                                telemetry=data,
                            )
                        except Exception as exc:
                            self._emit(
                                {
                                    "type": "runtime_error",
                                    "stage": "telemetry_publish",
                                    "ecu": ecu_id,
                                    "error": str(exc),
                                    "timestamp": time.time(),
                                }
                            )

                # The spectator camera is updated much more frequently than
                # the ECU loop, and CarlaBridge applies frame-rate-independent
                # damping to make the third-person view smooth.
                if self.bridge is not None and self.bridge.vehicle is not None:
                    self.bridge.follow_vehicle(
                        distance=10.0,
                        height=4.5,
                        pitch=-16.0,
                        smoothing=12.0,
                    )

                self.last_loop_time = time.time()
            except Exception as exc:
                self._emit(
                    {
                        "type": "runtime_error",
                        "stage": "simulation_loop",
                        "error": str(exc),
                        "timestamp": time.time(),
                    }
                )

            elapsed = time.monotonic() - started
            self._stop_event.wait(max(0.0, loop_interval - elapsed))

    def _emit(self, event: dict[str, Any]) -> None:
        if self.event_callback is None:
            return
        try:
            self.event_callback(event)
        except Exception:
            pass

    def _on_telemetry_message(self, topic: str, payload: dict[str, Any]) -> None:
        receiver_result = None
        if topic == BCM_COMMAND and self.bcm is not None:
            receiver_result = self.bcm.consume_command(payload)
        elif topic == TCU_TELEMETRY and self.tcu is not None:
            receiver_result = self.tcu.consume_telemetry(payload)
        elif topic == CHARGING_TELEMETRY and self.charging is not None:
            receiver_result = self.charging.consume_session_telemetry(payload)
        if receiver_result and receiver_result.get("message_id"):
            self._ack_receiver_message(receiver_result["message_id"], receiver_result)

        self._emit(
            {
                "type": "telemetry",
                "topic": topic,
                "payload": payload,
                "timestamp": time.time(),
            }
        )

        ecu = str(payload.get("ecu", "")).upper()
        if ecu not in VALIDATED_TELEMETRY_ECUS:
            return

        try:
            ground_truth = self.get_ground_truth()
            trusted_soc = self.state.battery_soc if self.state is not None else None
            if ecu in {"VCU", "TCU"} and ground_truth is None:
                return

            finding = self.ground_truth_validator.validate_message(
                topic,
                payload,
                carla_ground_truth=ground_truth,
                trusted_battery_soc=trusted_soc,
            )
            self._emit(
                {
                    "type": "telemetry_finding",
                    "event_type": "ground_truth_validation",
                    "timestamp": time.time(),
                    "detected": bool(finding.detected),
                    "attack_type": finding.attack_type,
                    "ecu": finding.ecu,
                    "field": finding.field,
                    "severity": finding.severity,
                    "reason": finding.reason,
                    "deviation": finding.deviation,
                    "tolerance": finding.tolerance,
                    "actual_value": finding.actual_value,
                    "reported_value": finding.reported_value,
                }
            )

            if finding.detected and self.runtime_response is not None:
                result = self.runtime_response.handle_finding(finding)
                actions = list(result.actions)

                # While the EV is driving autonomously, any confirmed high or
                # critical integrity anomaly causes a fail-safe stop. Critical
                # findings already include an emergency brake in the normal
                # response policy; HIGH findings get the autonomous safety
                # override here.
                if (
                    finding.detected
                    and str(finding.severity).upper() in {"HIGH", "CRITICAL"}
                    and self.state is not None
                    and self.state.autonomous_mode
                    and not any(action.action == "emergency_brake" for action in actions)
                    and self.response_engine is not None
                ):
                    actions.append(
                        self.response_engine.emergency_brake(
                            ecu=finding.ecu,
                            attack_type=finding.attack_type,
                            severity=finding.severity,
                            reason="autonomous safety stop after confirmed telemetry integrity anomaly",
                        )
                    )

                for action in actions:
                    if action.action == "emergency_brake":
                        self._enter_safe_stop()
                    self._emit(
                        {
                            "type": "response_action",
                            "event_type": "response",
                            "timestamp": action.timestamp,
                            "action": action.action,
                            "ecu": action.ecu,
                            "attack_type": action.attack_type,
                            "severity": action.severity,
                            "executed": action.executed,
                            "reason": action.reason,
                        }
                    )
        except Exception as exc:
            self._emit(
                {
                    "type": "runtime_error",
                    "stage": "telemetry_validation",
                    "error": str(exc),
                    "timestamp": time.time(),
                }
            )

    def _ack_receiver_message(self, message_id: str, result: dict[str, Any]) -> None:
        with self._receiver_lock:
            waiter = self._receiver_waiters.get(str(message_id))
            if waiter is None:
                return
            event, _ = waiter
            self._receiver_waiters[str(message_id)] = (event, dict(result))
            event.set()

    def publish_and_wait_for_receiver(
        self, topic: str, message: dict[str, Any], *, timeout: float = 3.0
    ) -> dict[str, Any]:
        """Publish on the existing broker and await the subscribed ECU handler."""
        if self.publisher is None:
            raise RuntimeError("Local MQTT publisher is unavailable.")
        message_id = str(message.get("message_id") or "")
        if not message_id:
            raise ValueError("Receiver-bound messages require a message_id.")
        event = threading.Event()
        with self._receiver_lock:
            self._receiver_waiters[message_id] = (event, None)
        published = self.publisher.publish(topic, message, qos=1)
        if not published:
            with self._receiver_lock:
                self._receiver_waiters.pop(message_id, None)
            return {"published": False, "consumed": False, "message_id": message_id}
        received = event.wait(timeout)
        with self._receiver_lock:
            _event, result = self._receiver_waiters.pop(message_id, (event, None))
        return {
            "published": True, "consumed": bool(received and result and result.get("processed")),
            "message_id": message_id, "receiver_result": result,
        }

    def deliver_bcm_command(self, command: str) -> dict[str, Any]:
        if command not in {"lock", "unlock"}:
            raise ValueError("BCM command must be lock or unlock.")
        self.control_sequence += 1
        message = create_message(
            ecu="BCM", message_type="command", data={"command": command},
            sequence=self.control_sequence, vehicle_id=VEHICLE_ID,
        )
        receipt = self.publish_and_wait_for_receiver(BCM_COMMAND, message)
        return receipt

    def publish_gps_attack(self, scenario: Any) -> dict[str, Any]:
        return self.publish_and_wait_for_receiver(scenario.topic, scenario.message)

    def publish_charging_session(self, message: dict[str, Any]) -> dict[str, Any]:
        return self.publish_and_wait_for_receiver(CHARGING_TELEMETRY, message)

    def _on_security_event(self, event: Any) -> None:
        self._emit(
            {
                "type": "security_gateway",
                "action": event.action,
                "reason": event.reason,
                "topic": event.topic,
                "ecu": event.ecu,
                "command": event.command,
                "message_id": event.message_id,
                "sequence": event.sequence,
                "timestamp": event.checked_at,
            }
        )

        # A blocked malicious VCU command is itself a security event. During
        # autonomous patrol, fail closed and stop the EV so the attack has a
        # visible, physical consequence in the simulator.
        if getattr(event, "action", None) == "BLOCK" and self.response_engine is not None:
            action = self.response_engine.emergency_brake(
                ecu=str(getattr(event, "ecu", None) or "VCU"),
                attack_type="control_injection",
                severity="HIGH",
                reason=str(getattr(event, "reason", "blocked malicious control command")),
            )
            self._enter_safe_stop()
            self._emit(
                {
                    "type": "response_action",
                    "event_type": "response",
                    "timestamp": action.timestamp,
                    "action": action.action,
                    "ecu": action.ecu,
                    "attack_type": action.attack_type,
                    "severity": action.severity,
                    "executed": action.executed,
                    "reason": action.reason,
                }
            )

    def get_ground_truth(self) -> dict[str, Any] | None:
        if self.bridge is None or self.bridge.vehicle is None:
            return None
        try:
            return self.bridge.get_ground_truth_state()
        except Exception:
            return None

    def get_state_snapshot(self) -> dict[str, Any]:
        state = self.state
        if state is None:
            return {}
        return {
            "speed_kmh": state.speed_kmh,
            "acceleration_mps2": state.acceleration,
            "battery_soc": state.battery_soc,
            "battery_temp": state.battery_temp,
            "motor_rpm": state.motor_rpm,
            "motor_temp": state.motor_temp,
            "doors_locked": state.doors_locked,
            "doors_open": state.doors_open,
            "reported_gps": state.reported_gps,
            "autonomous_mode": state.autonomous_mode,
            "planned_throttle": state.planned_throttle,
            "planned_brake": state.planned_brake,
            "planned_steer": state.planned_steer,
            "charging_state": state.charging_state,
            "charge_port_locked": state.charge_port_locked,
            "vehicle_disabled_flag": state.vehicle_disabled_flag,
            "camera_feed_source": state.camera_feed_source,
            "firmware_version": state.firmware_version,
            "last_updated": state.last_updated,
        }

    def get_ecu_status(self) -> dict[str, str]:
        manager = self.manager
        if manager is None:
            return {}
        return {ecu_id: ecu.status for ecu_id, ecu in manager.ecus.items()}

    def get_runtime_status(self) -> dict[str, Any]:
        control = self.control_bridge
        response = self.runtime_response
        bridge = self.bridge
        vehicle_status = (
            bridge.get_vehicle_status()
            if bridge is not None and callable(getattr(bridge, "get_vehicle_status", None))
            else {"spawned": False, "actor_id": None, "type_id": None,
                  "door_animation_supported": None}
        )
        return {
            "running": self.running,
            "started_at": self.started_at,
            "last_loop_time": self.last_loop_time,
            "start_error": self.start_error,
            "vehicle_id": VEHICLE_ID,
            "carla_vehicle": vehicle_status,
            "ecu_status": self.get_ecu_status(),
            "control_bridge": {
                "received": control.received_count if control else 0,
                "accepted": control.accepted_count if control else 0,
                "rejected": control.rejected_count if control else 0,
                "last_command": control.last_command if control else None,
                "last_rejection_reason": control.last_rejection_reason if control else None,
            },
            "response": response.status() if response else {},
            "camera": self.camera_status(),
            "bcm": self.bcm.telemetry() if self.bcm is not None else {},
            "bms": self.bms.telemetry() if self.bms is not None else {},
            "charging": self.charging.telemetry() if self.charging is not None else {},
            "tcu": self.tcu.telemetry() if self.tcu is not None else {},
            "ota": self.ota.telemetry() if self.ota is not None else {},
            "autonomy": self.bridge.get_autonomy_status() if self.bridge is not None else {"enabled": False, "mode": "MANUAL"},
        }

    def camera_status(self) -> dict[str, Any]:
        camera = self.camera
        if camera is None:
            return {"enabled": self.camera_enabled, "attached": False, "frame_available": False}
        return {
            "enabled": self.camera_enabled,
            "attached": self.bridge is not None and self.bridge.camera is not None,
            "view": self.bridge.camera_view if self.bridge is not None else None,
            "frame_available": bool(camera.frame_available),
            "frame_sequence": int(camera.frame_sequence),
            "source": camera.vehicle_state.camera_feed_source,
            "last_frame_timestamp": camera.last_frame_timestamp,
            "last_frame_size": camera.last_frame_size,
            **camera.frame_metadata(),
            **camera.attack_status(),
        }

    def get_camera_jpeg(self) -> bytes | None:
        if self.camera is None or not self.running:
            return None
        if self.bridge is None or self.bridge.camera is None:
            return None
        return self.camera.latest_jpeg_frame()

    def camera_mjpeg_stream(self, interval: float = 0.10) -> Iterator[bytes]:
        """Yield an MJPEG stream for a browser ``<img>`` element."""
        last_sequence: int | None = None
        while self.running and not self._stop_event.is_set():
            processed = self.camera.latest_processed_frame() if self.camera is not None else None
            if processed is not None and processed.output_sequence != last_sequence:
                last_sequence = processed.output_sequence
                headers = (
                    f"X-Camera-Mode: {processed.mode}\r\n"
                    f"X-Original-Frame-ID: {processed.original_frame_id}\r\n"
                    f"X-Original-Timestamp: {processed.original_timestamp}\r\n"
                    f"X-Processed-Frame-ID: {processed.processed_frame_id}\r\n"
                    f"X-Processed-Timestamp: {processed.processed_timestamp}\r\n"
                ).encode("ascii")
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n"
                    + headers
                    + b"Cache-Control: no-cache\r\n\r\n"
                    + processed.jpeg + b"\r\n"
                )
            time.sleep(interval)

    def enable_camera(self, view: str = "rear") -> tuple[bool, str]:
        """Attach one low-resolution CARLA RGB sensor in the requested view."""
        if not self.running:
            raise RuntimeError("Start the SecureEV runtime before enabling the camera.")
        if self.bridge is None or self.bridge.vehicle is None:
            raise RuntimeError("No active CARLA vehicle is available.")
        view = str(view).strip().lower()
        if view not in {"front", "rear"}:
            raise ValueError("Camera view must be front or rear.")
        if self.bridge.camera is not None and self.bridge.camera_view == view:
            self.camera_enabled = True
            return True, f"CARLA {view} camera is already enabled."
        self.bridge.attach_rgb_camera(width=320, height=180, fov=90.0, view=view, sensor_tick=0.20)
        if self.camera is not None:
            self.camera.clear_frame_history()
        self.camera_enabled = True
        return True, f"CARLA {view} camera enabled."

    def disable_camera(self) -> tuple[bool, str]:
        """Detach the RGB camera to reduce rendering/GPU load."""
        if self.bridge is not None:
            self.bridge.disable_rgb_camera()
        if self.camera is not None:
            self.camera.set_live_source()
            self.camera.clear_frame_history()
        self.camera_enabled = False
        return True, "CARLA camera disabled."

    def set_autonomous_mode(
        self,
        target_speed_kmh: float | None = None,
        *,
        replan: bool = True,
    ) -> dict[str, Any]:
        if not self.running or self.bridge is None or self.bridge.vehicle is None or self.acu is None:
            raise RuntimeError("Start the SecureEV runtime before enabling autonomous mode.")
        speed = self.autonomous_target_speed_kmh if target_speed_kmh is None else max(5.0, min(60.0, float(target_speed_kmh)))
        self.autonomous_target_speed_kmh = speed
        self.acu.enable_autonomous_mode(speed)
        if replan or not self.bridge.autopilot_enabled:
            return self.bridge.start_autonomous_patrol(speed)
        return self.bridge.get_autonomy_status()

    def set_manual_mode(self) -> dict[str, Any]:
        if not self.running or self.bridge is None or self.acu is None:
            raise RuntimeError("Start the SecureEV runtime before enabling manual mode.")
        self.bridge.stop_autonomous_patrol()
        self.acu.disable_autonomous_mode()
        return self.bridge.get_autonomy_status()

    def send_control(self, throttle: float, brake: float, steer: float) -> bool:
        if self.publisher is None:
            raise RuntimeError("Runtime publisher is not available.")
        # Any user-authored VCU command explicitly switches the session to
        # manual mode so the Traffic Manager cannot fight the requested input.
        if self.acu is not None and self.acu.vehicle_state.autonomous_mode:
            self.set_manual_mode()
        self.control_sequence += 1
        message = create_vcu_control_message(
            command="set_control",
            data={"throttle": throttle, "brake": brake, "steer": steer},
            sequence=self.control_sequence,
            vehicle_id=VEHICLE_ID,
        )
        return self.publisher.publish("secureev/vcu/control", message, qos=1)

    def emergency_brake(self) -> bool:
        if self.publisher is None:
            raise RuntimeError("Runtime publisher is not available.")
        self._enter_safe_stop()
        self.control_sequence += 1
        message = create_vcu_control_message(
            command="emergency_brake",
            data={},
            sequence=self.control_sequence,
            vehicle_id=VEHICLE_ID,
        )
        return self.publisher.publish("secureev/vcu/control", message, qos=1)

    def _enter_safe_stop(self) -> None:
        """Disable autonomy and physically stop the simulated EV."""
        if self.bridge is not None and self.bridge.vehicle is not None:
            try:
                self.bridge.emergency_stop()
            except Exception as exc:
                self._emit({"type": "runtime_error", "stage": "safe_stop", "error": str(exc), "timestamp": time.time()})
        if self.acu is not None:
            try:
                self.acu.disable_autonomous_mode()
            except Exception:
                pass

    def launch_attack(self, name: str) -> dict[str, Any]:
        if not self.running or self.publisher is None:
            raise RuntimeError("Start the SecureEV runtime before launching attacks.")

        name = name.strip().lower()
        sequence = self.control_sequence + 1000

        if name == "gps_spoofing":
            assert self.data_attacker is not None
            scenario = self.data_attacker.gps_spoofing(sequence=1)
        elif name == "speed_spoofing":
            assert self.data_attacker is not None
            scenario = self.data_attacker.speed_spoofing(sequence=1)
        elif name == "battery_soc_spoofing":
            assert self.data_attacker is not None
            scenario = self.data_attacker.battery_soc_spoofing(sequence=1)
        elif name == "unauthorized_acceleration":
            assert self.control_attacker is not None
            scenario = self.control_attacker.unauthorized_acceleration(sequence=sequence)
        elif name == "out_of_range_control":
            assert self.control_attacker is not None
            scenario = self.control_attacker.out_of_range_control(sequence=sequence + 1)
        elif name == "unauthorized_command":
            assert self.control_attacker is not None
            scenario = self.control_attacker.unauthorized_command(sequence=sequence + 2)
        else:
            raise ValueError(f"Unsupported attack: {name}")

        published = self.publisher.publish(scenario.topic, scenario.message, qos=1)
        return {
            "name": scenario.name,
            "topic": scenario.topic,
            "ecu": getattr(scenario, "ecu", "VCU"),
            "description": scenario.description,
            "published": bool(published),
            "timestamp": time.time(),
        }
