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

from blue_team.detection_engine import DetectionEngine, IDSFinding
from blue_team.ground_truth_validator import GroundTruthValidator
from blue_team.intrusion_prevention import IntrusionPreventionSystem
from blue_team.integrity_checker import IntegrityChecker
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
from network.message_schema import create_message
from network.ecu_telemetry_bridge import ECUTelemetryBridge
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
from red_team.firmware_attacks import FirmwareAttacker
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
UNAUTHORIZED_ACCELERATION_MAX_KMH = min(
    35.0, max(5.0, float(os.getenv("SECUREEV_ATTACK_MAX_SPEED_KMH", "35")))
)
UNAUTHORIZED_ACCELERATION_DURATION_SECONDS = min(
    3.0, max(0.5, float(os.getenv("SECUREEV_ATTACK_DURATION_SECONDS", "3")))
)
LEGACY_ATTACK_IDS = {
    "gps_spoofing",
    "speed_spoofing",
    "battery_soc_spoofing",
    "unauthorized_acceleration",
    "out_of_range_control",
    "unauthorized_command",
    "replay_control",
    "cloud_update_attack",
    "ecu_update_attack",
}


class SecureEVRuntime:
    """Own one live SecureEV CARLA/digital-twin session."""

    def __init__(
        self,
        event_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.event_callback = event_callback
        self._lock = threading.RLock()
        self._carla_operation_lock = threading.RLock()
        self._attack_condition = threading.Condition()
        self._receiver_lock = threading.RLock()
        self._receiver_waiters: dict[str, tuple[threading.Event, dict[str, Any] | None]] = {}
        self._attack_execution_by_message_id: dict[str, str] = {}
        self._telemetry_outcomes: dict[str, dict[str, Any]] = {}
        self._control_outcomes: dict[str, dict[str, Any]] = {}
        self._stop_event = threading.Event()
        self._quarantine_reported: set[str] = set()
        self._safe_stop_latched = False
        self._reported_speed_kmh: float | None = None
        self._speed_spoof_value: float | None = None
        self._speed_spoof_until = 0.0
        self._unauthorized_acceleration: dict[str, float] | None = None
        self._thread: threading.Thread | None = None

        self.running = False
        self.start_error: str | None = None
        self.started_at: float | None = None
        self.last_loop_time: float | None = None
        self.last_loop_stage: str | None = None
        self.last_loop_error: str | None = None

        self.bridge: CarlaBridge | None = None
        self.cloud_update_source = LocalCloudUpdateSource()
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
        self.detection_engine = DetectionEngine()
        self.intrusion_prevention = IntrusionPreventionSystem()
        firmware_key = os.getenv("SECUREEV_FIRMWARE_SIGNING_KEY")
        self.integrity_checker = IntegrityChecker(
            firmware_key.encode("utf-8") if firmware_key else None
        )

        self.control_attacker: ControlInjectionAttacker | None = None
        self.data_attacker: DataSpoofingAttacker | None = None
        self.firmware_attacker = FirmwareAttacker()

    def start(self) -> tuple[bool, str]:
        with self._lock:
            if self.running:
                return True, "SecureEV runtime is already running."
            self.start_error = None
            self.last_loop_time = None
            self.last_loop_stage = None
            self.last_loop_error = None
            self.camera_enabled = CAMERA_ENABLED_BY_DEFAULT
            self._stop_event.clear()
            self._quarantine_reported.clear()
            self._safe_stop_latched = False
            self._reported_speed_kmh = None
            self._speed_spoof_value = None
            self._speed_spoof_until = 0.0
            self._unauthorized_acceleration = None

        with self._attack_condition:
            self._telemetry_outcomes.clear()
            self._control_outcomes.clear()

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
                bridge.attach_rgb_camera(width=320, height=180, fov=90.0)

            state = VehicleState(battery_soc=80.0)
            vcu = VCU(state, bridge)
            charging = ChargingController(state, charging_power_kw=11.0)
            bms = BMS(state, vcu=vcu, charging_controller=charging)
            bcm = BCM(state, bridge)
            mcu = MCU(state, vcu=vcu)
            tcu = TCU(state, bridge)
            acu = ACU(state)
            camera = CameraModule(state, bridge)
            ota = OTAManager(state, self.integrity_checker)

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
            response_engine = ResponseEngine(
                vcu=vcu,
                emergency_brake_handler=self._request_safe_stop,
            )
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

    def set_protection_mode(self, mode: str) -> str:
        """Set IPS enforcement mode without resetting it on runtime restart."""
        return self.intrusion_prevention.set_mode(mode)

    def reject_attack_attempt(
        self,
        attack_id: str,
        *,
        target: str,
        execution_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Record and block an allowlisted scenario before it can have effects."""
        decision = self.intrusion_prevention.inspect_attack_attempt(attack_id)
        if decision is None:
            return None

        timestamp = time.time()
        execution_id = execution_id or f"ips-{uuid.uuid4()}"
        reason = str(decision["reason"])
        self._emit(
            {
                "type": "ids_detection",
                "event_type": "ids_detection",
                "timestamp": timestamp,
                "detected": True,
                "execution_id": execution_id,
                "attack_id": attack_id,
                "attack_type": "controlled_attack_attempt",
                "ecu": target,
                "field": "attack_execution",
                "severity": "HIGH",
                "reason": reason,
                "evidence": {
                    "ips_rule": decision["rule"],
                    "attack_executed": False,
                    "state_changed": False,
                },
                "mitigation_status": "blocked_by_ips",
            }
        )
        self._emit(
            {
                "type": "response_action",
                "event_type": "response",
                "timestamp": timestamp,
                "execution_id": execution_id,
                "action": "block_attack",
                "ecu": target,
                "attack_type": "controlled_attack_attempt",
                "severity": "HIGH",
                "executed": True,
                "reason": reason,
            }
        )
        return {
            "decision": decision,
            "execution_id": execution_id,
            "timestamp": timestamp,
        }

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

        with self._carla_operation_lock:
            self._safe_stop_latched = False
            self._speed_spoof_value = None
            self._speed_spoof_until = 0.0
            self._unauthorized_acceleration = None
            self.bridge.reset_vehicle(spawn_index=spawn_index)
            if self.autonomous_by_default and self.acu is not None:
                self.acu.enable_autonomous_mode(self.autonomous_target_speed_kmh)
                self.bridge.start_autonomous_patrol(self.autonomous_target_speed_kmh)
            elif self.acu is not None:
                self.acu.disable_autonomous_mode()
            if self.control_bridge is not None:
                self.control_bridge.clear_pending_commands()
            if self.security_gateway is not None:
                self.security_gateway.reset()
        if self.camera is not None:
            try:
                self.camera.set_live_source()
            except Exception:
                pass
        if self.response_engine is not None:
            self.response_engine.clear_runtime_state()
        self._quarantine_reported.clear()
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
                self.last_loop_stage = "command_processing"

                # Process newly-arrived commands on every high-rate loop so
                # dashboard controls remain responsive.
                self.control_bridge.process_pending_commands(
                    max_commands=20,
                    command_filter=self._allow_pending_command,
                )
                with self._carla_operation_lock:
                    if self._safe_stop_latched and self.bridge is not None:
                        self.bridge.emergency_stop()
                    self._run_unauthorized_acceleration(now)

                # Digital-twin ECU updates and MQTT telemetry remain at 10 Hz.
                if now >= next_twin_tick:
                    self.last_loop_stage = "digital_twin_tick"
                    with self._carla_operation_lock:
                        telemetry = self.manager.tick()
                    next_twin_tick += twin_interval
                    if next_twin_tick <= now:
                        next_twin_tick = now + twin_interval

                    for ecu_id, data in telemetry.items():
                        topic = ECU_TOPICS.get(ecu_id)
                        if topic is None:
                            continue
                        try:
                            self.last_loop_stage = f"telemetry_publish:{ecu_id}"
                            if (
                                ecu_id == "VCU"
                                and self._speed_spoof_until > time.monotonic()
                                and self._speed_spoof_value is not None
                            ):
                                data = dict(data)
                                data["speed_kmh"] = self._speed_spoof_value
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
                self.last_loop_stage = "spectator_follow"
                with self._carla_operation_lock:
                    if self.bridge is not None and self.bridge.vehicle is not None:
                        self.bridge.follow_vehicle(
                            distance=10.0,
                            height=4.5,
                            pitch=-16.0,
                            smoothing=12.0,
                        )

                self.last_loop_time = time.time()
                self.last_loop_stage = None
                self.last_loop_error = None
            except Exception as exc:
                self.last_loop_error = str(exc)
                self._emit(
                    {
                        "type": "runtime_error",
                        "stage": self.last_loop_stage or "simulation_loop",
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

    def report_ids_finding(self, finding: IDSFinding) -> None:
        """Publish a correlated IDS finding and reuse supported responses."""
        existing_outcome = self._telemetry_outcomes.get(str(finding.message_id))
        already_mitigated = bool(
            finding.attack_type == "gps_spoofing"
            and existing_outcome
            and existing_outcome.get("detected")
        )
        evidence = finding.evidence
        already_mitigated = already_mitigated or bool(
            (finding.attack_type == "tampered_cloud_update"
             and evidence.get("firmware_unchanged")
             and evidence.get("outcome") == "REJECTED")
            or (finding.attack_type == "tampered_ecu_update"
                and evidence.get("update_rejected"))
            or (finding.attack_type == "charging_identity_spoofing"
                and not evidence.get("receiver_consumed"))
        )
        self._emit(
            {
                "type": "ids_detection",
                "event_type": "ids_detection",
                "timestamp": time.time(),
                "detected": True,
                "execution_id": finding.execution_id,
                "message_id": finding.message_id,
                "attack_id": finding.attack_id,
                "attack_type": finding.attack_type,
                "ecu": finding.ecu,
                "field": finding.field,
                "severity": finding.severity,
                "reason": finding.reason,
                "evidence": finding.evidence,
                "mitigation_status": (
                    "handled_by_existing_defense" if already_mitigated
                    else "response_pending" if finding.response_supported
                    else "alert_only"
                ),
            }
        )

        if (
            already_mitigated
            or not finding.response_supported
            or self.runtime_response is None
        ):
            return

        result = self.runtime_response.handle_finding(finding)
        for action in result.actions:
            if action.action == "emergency_brake":
                self._enter_safe_stop()
            self._emit(
                {
                    "type": "response_action",
                    "event_type": "response",
                    "timestamp": action.timestamp,
                    "execution_id": finding.execution_id,
                    "message_id": finding.message_id,
                    "action": action.action,
                    "ecu": action.ecu,
                    "attack_type": action.attack_type,
                    "severity": action.severity,
                    "executed": action.executed,
                    "reason": action.reason,
                }
            )

    def _on_telemetry_message(self, topic: str, payload: dict[str, Any]) -> None:
        message_id = payload.get("message_id")
        with self._receiver_lock:
            execution_id = self._attack_execution_by_message_id.get(str(message_id))

        ecu = str(payload.get("ecu", "")).upper()
        prevalidated_finding = None
        prevalidated_ground_truth = None

        if self.intrusion_prevention.enforcing and topic == BCM_COMMAND:
            data = payload.get("data")
            command = data.get("command") if isinstance(data, dict) else None
            self._reject_ips_input(
                attack_id="unlock_lock",
                attack_type="unauthorized_bcm_command",
                ecu="BCM",
                field="door_lock_state",
                severity="HIGH",
                reason="IPS rejected a BCM command because this MQTT path has no authenticated command identity.",
                message_id=message_id,
                execution_id=execution_id,
                evidence={
                    "command": command,
                    "receiver_processed": False,
                    "state_changed": False,
                },
                response_action="reject_command",
            )
            return

        if self.intrusion_prevention.enforcing and ecu in VALIDATED_TELEMETRY_ECUS:
            prevalidated_ground_truth = self.get_ground_truth()
            trusted_soc = self.state.battery_soc if self.state is not None else None
            if ecu in {"VCU", "TCU"} and prevalidated_ground_truth is None:
                self._reject_ips_input(
                    attack_id="network_telemetry",
                    attack_type="ground_truth_unavailable",
                    ecu=ecu,
                    field="telemetry",
                    severity="HIGH",
                    reason="IPS rejected telemetry because trusted CARLA ground truth is unavailable.",
                    message_id=message_id,
                    execution_id=execution_id,
                    evidence={"receiver_processed": False, "state_changed": False},
                    response_action="reject_telemetry",
                )
                return
            try:
                prevalidated_finding = self.ground_truth_validator.validate_message(
                    topic,
                    payload,
                    carla_ground_truth=prevalidated_ground_truth,
                    trusted_battery_soc=trusted_soc,
                )
            except (TypeError, ValueError) as exc:
                self._reject_ips_input(
                    attack_id="network_telemetry",
                    attack_type="invalid_telemetry",
                    ecu=ecu,
                    field="telemetry",
                    severity="HIGH",
                    reason=f"IPS rejected telemetry it could not validate: {exc}",
                    message_id=message_id,
                    execution_id=execution_id,
                    evidence={"receiver_processed": False, "state_changed": False},
                    response_action="reject_telemetry",
                )
                return
            if prevalidated_finding.detected:
                attack_id = (
                    "geolocation_spoofing"
                    if prevalidated_finding.field == "reported_gps"
                    else "network_telemetry"
                )
                self._reject_ips_input(
                    attack_id=attack_id,
                    attack_type=prevalidated_finding.attack_type,
                    ecu=prevalidated_finding.ecu,
                    field=prevalidated_finding.field,
                    severity=prevalidated_finding.severity,
                    reason=prevalidated_finding.reason,
                    message_id=message_id,
                    execution_id=execution_id,
                    evidence={
                        "actual_value": prevalidated_finding.actual_value,
                        "reported_value": prevalidated_finding.reported_value,
                        "deviation": prevalidated_finding.deviation,
                        "tolerance": prevalidated_finding.tolerance,
                        "receiver_processed": False,
                        "state_changed": False,
                    },
                    response_action="reject_telemetry",
                )
                return

        if self.response_engine is not None and not self.response_engine.is_ecu_trusted(ecu):
            if ecu not in self._quarantine_reported:
                self._quarantine_reported.add(ecu)
                self._emit(
                    {
                        "type": "telemetry_quarantined",
                        "ecu": ecu,
                        "topic": topic,
                        "message_id": message_id,
                        "execution_id": execution_id,
                        "reason": "ECU is isolated after a confirmed integrity finding",
                        "timestamp": time.time(),
                    }
                )
            if isinstance(message_id, str):
                self._ack_receiver_message(
                    message_id,
                    {
                        "message_id": message_id,
                        "processed": False,
                        "reason": "ECU is isolated after a confirmed integrity finding",
                    },
                )
            return

        receiver_result = None
        if topic == BCM_COMMAND and self.bcm is not None:
            receiver_result = self.bcm.consume_command(payload)
        elif topic == TCU_TELEMETRY and self.tcu is not None:
            receiver_result = self.tcu.consume_telemetry(payload)
        elif topic == CHARGING_TELEMETRY and self.charging is not None:
            receiver_result = self.charging.consume_session_telemetry(payload)
        if receiver_result and receiver_result.get("message_id"):
            self._ack_receiver_message(receiver_result["message_id"], receiver_result)

        if receiver_result and receiver_result.get("detected"):
            message_data = payload.get("data")
            self._emit(
                {
                    "type": "ids_detection",
                    "event_type": "ids_detection",
                    "timestamp": time.time(),
                    "detected": True,
                    "execution_id": execution_id,
                    "message_id": receiver_result.get("message_id"),
                    "attack_id": "vehicle_flag_charging",
                    "attack_type": receiver_result.get("attack_type", "charging_identity_spoofing"),
                    "ecu": ecu,
                    "field": "session_vehicle_id",
                    "severity": "HIGH",
                    "reason": receiver_result.get("reason", "Charging session identity validation failed."),
                    "evidence": {
                        "receiver_processed": receiver_result.get("processed"),
                        "receiver_reason": receiver_result.get("reason"),
                        "reported_vehicle_id": (
                            message_data.get("vehicle_id")
                            if isinstance(message_data, dict) else None
                        ),
                    },
                    "mitigation_status": "blocked_by_receiver",
                }
            )
            return

        if ecu not in VALIDATED_TELEMETRY_ECUS:
            self._emit({"type": "telemetry", "topic": topic, "payload": payload, "timestamp": time.time()})
            return

        try:
            ground_truth = (
                prevalidated_ground_truth
                if prevalidated_finding is not None
                else self.get_ground_truth()
            )
            trusted_soc = self.state.battery_soc if self.state is not None else None
            if ecu in {"VCU", "TCU"} and ground_truth is None:
                return

            finding = prevalidated_finding or self.ground_truth_validator.validate_message(
                topic,
                payload,
                carla_ground_truth=ground_truth,
                trusted_battery_soc=trusted_soc,
            )
            if isinstance(message_id, str):
                with self._attack_condition:
                    self._telemetry_outcomes[message_id] = {
                        "detected": finding.detected,
                        "attack_type": finding.attack_type,
                        "reason": finding.reason,
                    }
                    if len(self._telemetry_outcomes) > 500:
                        self._telemetry_outcomes.pop(next(iter(self._telemetry_outcomes)))
                    self._attack_condition.notify_all()
            trusted = not finding.detected
            if ecu == "VCU" and "speed_kmh" in (payload.get("data") or {}):
                self._reported_speed_kmh = float(payload["data"]["speed_kmh"])
            self._emit(
                {
                    "type": "telemetry_finding",
                    "event_type": "ground_truth_validation",
                    "timestamp": time.time(),
                    "execution_id": execution_id,
                    "message_id": message_id,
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
                            "execution_id": execution_id,
                            "message_id": message_id,
                            "action": action.action,
                            "ecu": action.ecu,
                            "attack_type": action.attack_type,
                            "severity": action.severity,
                            "executed": action.executed,
                            "reason": action.reason,
                        }
                    )
            if trusted or finding.detected:
                self._emit({"type": "telemetry", "topic": topic, "payload": payload, "timestamp": time.time()})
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

    def _reject_ips_input(
        self,
        *,
        attack_id: str,
        attack_type: str,
        ecu: str,
        field: str,
        severity: str,
        reason: str,
        message_id: Any,
        execution_id: str | None,
        evidence: dict[str, Any],
        response_action: str,
    ) -> None:
        timestamp = time.time()
        if isinstance(message_id, str):
            with self._attack_condition:
                self._telemetry_outcomes[message_id] = {
                    "detected": True,
                    "attack_type": attack_type,
                    "reason": reason,
                }
                if len(self._telemetry_outcomes) > 500:
                    self._telemetry_outcomes.pop(next(iter(self._telemetry_outcomes)))
                self._attack_condition.notify_all()

        self._emit(
            {
                "type": "ids_detection",
                "event_type": "ids_detection",
                "timestamp": timestamp,
                "detected": True,
                "execution_id": execution_id,
                "message_id": message_id if isinstance(message_id, str) else None,
                "attack_id": attack_id,
                "attack_type": attack_type,
                "ecu": ecu,
                "field": field,
                "severity": severity,
                "reason": reason,
                "evidence": evidence,
                "mitigation_status": "blocked_by_ips",
            }
        )
        self._emit(
            {
                "type": "response_action",
                "event_type": "response",
                "timestamp": timestamp,
                "execution_id": execution_id,
                "message_id": message_id if isinstance(message_id, str) else None,
                "action": response_action,
                "ecu": ecu,
                "attack_type": attack_type,
                "severity": severity,
                "executed": True,
                "reason": reason,
            }
        )
        if isinstance(message_id, str):
            self._ack_receiver_message(
                message_id,
                {
                    "message_id": message_id,
                    "processed": False,
                    "detected": True,
                    "reason": reason,
                    "mitigation_status": "blocked_by_ips",
                },
            )

    def publish_and_wait_for_receiver(
        self,
        topic: str,
        message: dict[str, Any],
        *,
        timeout: float = 3.0,
        execution_id: str | None = None,
    ) -> dict[str, Any]:
        if self.publisher is None:
            raise RuntimeError("Local MQTT publisher is unavailable.")
        message_id = str(message.get("message_id") or "")
        if not message_id:
            raise ValueError("Receiver-bound messages require a message_id.")
        event = threading.Event()
        with self._receiver_lock:
            self._receiver_waiters[message_id] = (event, None)
            if execution_id is not None:
                self._attack_execution_by_message_id[message_id] = execution_id
                if len(self._attack_execution_by_message_id) > 500:
                    self._attack_execution_by_message_id.pop(
                        next(iter(self._attack_execution_by_message_id))
                    )
        published = self.publisher.publish(topic, message, qos=1)
        if not published:
            with self._receiver_lock:
                self._receiver_waiters.pop(message_id, None)
                self._attack_execution_by_message_id.pop(message_id, None)
            return {"published": False, "consumed": False, "message_id": message_id}
        received = event.wait(timeout)
        with self._receiver_lock:
            _event, result = self._receiver_waiters.pop(message_id, (event, None))
        return {
            "published": True, "consumed": bool(received and result and result.get("processed")),
            "message_id": message_id, "receiver_result": result,
        }

    def deliver_bcm_command(
        self, command: str, execution_id: str | None = None
    ) -> dict[str, Any]:
        if command not in {"lock", "unlock"}:
            raise ValueError("BCM command must be lock or unlock.")
        self.control_sequence += 1
        message = create_message(
            ecu="BCM", message_type="command", data={"command": command},
            sequence=self.control_sequence, vehicle_id=VEHICLE_ID,
        )
        return self.publish_and_wait_for_receiver(
            BCM_COMMAND, message, execution_id=execution_id
        )

    def publish_gps_attack(
        self, scenario: Any, execution_id: str | None = None
    ) -> dict[str, Any]:
        return self.publish_and_wait_for_receiver(
            scenario.topic, scenario.message, execution_id=execution_id
        )

    def publish_charging_session(
        self, message: dict[str, Any], execution_id: str | None = None
    ) -> dict[str, Any]:
        return self.publish_and_wait_for_receiver(
            CHARGING_TELEMETRY, message, execution_id=execution_id
        )

    def _on_security_event(self, event: Any) -> None:
        message_id = getattr(event, "message_id", None)
        if isinstance(message_id, str):
            with self._attack_condition:
                self._control_outcomes[message_id] = {
                    "action": event.action,
                    "reason": event.reason,
                }
                if len(self._control_outcomes) > 500:
                    self._control_outcomes.pop(next(iter(self._control_outcomes)))
                self._attack_condition.notify_all()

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

        # A command rejected before reaching the VCU does not by itself
        # require stopping an otherwise trusted autonomous patrol.
        if getattr(event, "action", None) == "BLOCK":
            self._emit(
                {
                    "type": "response_action",
                    "event_type": "response",
                    "timestamp": time.time(),
                    "action": "command_rejected",
                    "ecu": str(getattr(event, "ecu", None) or "VCU"),
                    "attack_type": "control_injection",
                    "severity": "HIGH",
                    "executed": True,
                    "reason": str(getattr(event, "reason", "command rejected")),
                }
            )

    def get_ground_truth(self) -> dict[str, Any] | None:
        if self.bridge is None or self.bridge.vehicle is None:
            return None
        try:
            with self._carla_operation_lock:
                return self.bridge.get_ground_truth_state()
        except Exception:
            return None

    def get_state_snapshot(self) -> dict[str, Any]:
        state = self.state
        if state is None:
            return {}
        return {
            "speed_kmh": state.speed_kmh,
            "trusted_speed_kmh": state.speed_kmh,
            "reported_speed_kmh": (
                self._reported_speed_kmh
                if self._reported_speed_kmh is not None
                else state.speed_kmh
            ),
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
        if bridge is not None:
            with self._carla_operation_lock:
                vehicle_status = (
                    bridge.get_vehicle_status()
                    if callable(getattr(bridge, "get_vehicle_status", None))
                    else {"spawned": False, "actor_id": None, "type_id": None,
                          "door_animation_supported": None}
                )
                autonomy_status = bridge.get_autonomy_status()
        else:
            vehicle_status = {
                "spawned": False,
                "actor_id": None,
                "type_id": None,
                "door_animation_supported": None,
            }
            autonomy_status = {"enabled": False, "mode": "MANUAL"}
        return {
            "running": self.running,
            "protection_mode": self.intrusion_prevention.mode,
            "started_at": self.started_at,
            "last_loop_time": self.last_loop_time,
            "last_loop_stage": self.last_loop_stage,
            "last_loop_error": self.last_loop_error,
            "start_error": self.start_error,
            "digital_twin": self.manager.status() if self.manager is not None else None,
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
            "integrity": {
                "firmware_signature_configured": self.integrity_checker.firmware_verification_configured,
                "untrusted_ecus": response.response_engine.get_status()["untrusted_ecus"]
                if response is not None
                else [],
            },
            "camera": self.camera_status(),
            "bcm": self.bcm.telemetry() if self.bcm is not None else {},
            "bms": self.bms.telemetry() if self.bms is not None else {},
            "charging": self.charging.telemetry() if self.charging is not None else {},
            "tcu": self.tcu.telemetry() if self.tcu is not None else {},
            "ota": self.ota.telemetry() if self.ota is not None else {},
            "autonomy": autonomy_status,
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
        processed = self.camera.latest_processed_frame() if self.camera is not None else None
        return processed.jpeg if processed is not None else None

    def camera_mjpeg_stream(self, interval: float = 0.10) -> Iterator[bytes]:
        """Yield an MJPEG stream for a browser ``<img>`` element."""
        last_frame: bytes | None = None
        while self.running and not self._stop_event.is_set():
            processed = self.camera.latest_processed_frame() if self.camera is not None else None
            if processed is not None and processed.jpeg != last_frame:
                last_frame = processed.jpeg
                headers = (
                    f"X-Camera-Mode: {processed.mode}\r\n"
                    f"X-Original-Frame-ID: {processed.original_frame_id}\r\n"
                    f"X-Original-Timestamp: {processed.original_timestamp}\r\n"
                    f"X-Processed-Frame-ID: {processed.processed_frame_id}\r\n"
                    f"X-Processed-Timestamp: {processed.processed_timestamp}\r\n"
                ).encode("ascii")
                yield (
                    b"--frame\r\n"
                    + b"Content-Type: image/jpeg\r\n"
                    + headers
                    + b"Cache-Control: no-cache\r\n"
                    + b"\r\n" + processed.jpeg + b"\r\n"
                )
            time.sleep(interval)

    def enable_camera(self, view: str = "rear") -> tuple[bool, str]:
        """Attach the low-resolution CARLA RGB camera on demand."""
        if not self.running:
            raise RuntimeError("Start the SecureEV runtime before enabling the camera.")
        if self.bridge is None or self.bridge.vehicle is None:
            raise RuntimeError("No active CARLA vehicle is available.")
        view = str(view).strip().lower()
        if view not in {"front", "rear"}:
            raise ValueError("Camera view must be front or rear.")
        with self._carla_operation_lock:
            if self.bridge.camera is not None and self.bridge.camera_view == view:
                self.camera_enabled = True
                return True, f"CARLA {view} camera is already enabled."
            self.bridge.attach_rgb_camera(width=320, height=180, fov=90.0, view=view)
            self.camera_enabled = True
        return True, f"CARLA {view} camera enabled."

    def disable_camera(self) -> tuple[bool, str]:
        """Detach the RGB camera to reduce rendering/GPU load."""
        with self._carla_operation_lock:
            if self.bridge is not None:
                self.bridge.disable_rgb_camera()
        self.camera_enabled = False
        return True, "CARLA camera disabled."

    def set_autonomous_mode(
        self,
        target_speed_kmh: float | None = None,
        *,
        replan: bool = True,
    ) -> dict[str, Any]:
        if self._safe_stop_latched:
            raise RuntimeError("Vehicle is in an emergency safe stop; recover before resuming.")
        if not self.running or self.bridge is None or self.bridge.vehicle is None or self.acu is None:
            raise RuntimeError("Start the SecureEV runtime before enabling autonomous mode.")
        speed = self.autonomous_target_speed_kmh if target_speed_kmh is None else max(5.0, min(60.0, float(target_speed_kmh)))
        self.autonomous_target_speed_kmh = speed
        with self._carla_operation_lock:
            self.acu.enable_autonomous_mode(speed)
            if replan or not self.bridge.autopilot_enabled:
                return self.bridge.start_autonomous_patrol(speed)
            return self.bridge.get_autonomy_status()

    def set_manual_mode(self) -> dict[str, Any]:
        if not self.running or self.bridge is None or self.acu is None:
            raise RuntimeError("Start the SecureEV runtime before enabling manual mode.")
        with self._carla_operation_lock:
            self.bridge.stop_autonomous_patrol()
            self.acu.disable_autonomous_mode()
            return self.bridge.get_autonomy_status()

    def send_control(self, throttle: float, brake: float, steer: float) -> bool:
        if self.publisher is None:
            raise RuntimeError("Runtime publisher is not available.")
        if self._safe_stop_latched and not (brake >= 1.0 and throttle == 0.0):
            raise RuntimeError("Vehicle is in an emergency safe stop; recover before controlling it.")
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

    def _request_safe_stop(self) -> bool:
        """Latch a stop request for execution by the runtime/CARLA thread."""
        self._safe_stop_latched = True
        if self.acu is not None:
            try:
                self.acu.disable_autonomous_mode()
            except Exception:
                pass
        return True

    def _enter_safe_stop(self) -> None:
        self._request_safe_stop()

    def _allow_pending_command(self, message: dict[str, Any]) -> bool:
        if not self._safe_stop_latched:
            return True
        command = str((message.get("data") or {}).get("command", "")).strip().lower()
        return command == "emergency_brake"

    def _run_unauthorized_acceleration(self, now: float) -> None:
        attack = self._unauthorized_acceleration
        if attack is None or self.bridge is None:
            return
        if self._safe_stop_latched or now >= attack["expires_at"]:
            if self.bridge.autopilot_enabled and not self._safe_stop_latched:
                self.bridge.set_patrol_target_speed(self.autonomous_target_speed_kmh)
            self._unauthorized_acceleration = None
            return
        if not self.bridge.autopilot_enabled:
            self._unauthorized_acceleration = None
            return
        self.bridge.set_patrol_target_speed(attack["target_speed_kmh"])
        attack["applied"] = 1.0
        with self._attack_condition:
            self._attack_condition.notify_all()

    def _start_unauthorized_acceleration(self) -> dict[str, float]:
        if self._unauthorized_acceleration is not None:
            raise RuntimeError("Unauthorized acceleration attack is already active.")
        if self._safe_stop_latched:
            raise RuntimeError("Vehicle is in an emergency safe stop; recover before attacking.")
        if self.bridge is None or self.bridge.vehicle is None or not self.bridge.autopilot_enabled:
            raise RuntimeError("Unauthorized acceleration requires active autonomous patrol.")
        actual_speed = float(self.bridge.get_ground_truth_state()["speed_kmh"])
        target_speed = min(
            UNAUTHORIZED_ACCELERATION_MAX_KMH,
            max(self.autonomous_target_speed_kmh + 5.0, actual_speed + 8.0),
        )
        self._unauthorized_acceleration = {
            "target_speed_kmh": target_speed,
            "started_at": time.time(),
            "expires_at": time.monotonic() + UNAUTHORIZED_ACCELERATION_DURATION_SECONDS,
            "before_speed_kmh": actual_speed,
            "applied": 0.0,
        }
        return dict(self._unauthorized_acceleration)

    def _wait_for_acceleration_effect(self, timeout: float = 0.75) -> bool:
        deadline = time.monotonic() + timeout
        with self._attack_condition:
            while self._unauthorized_acceleration is not None:
                if self._unauthorized_acceleration.get("applied") == 1.0:
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._attack_condition.wait(remaining)
        return False

    def launch_attack(self, name: str) -> dict[str, Any]:
        if not self.running or self.publisher is None:
            raise RuntimeError("Start the SecureEV runtime before launching attacks.")

        name = name.strip().lower()
        if name not in LEGACY_ATTACK_IDS:
            raise ValueError(f"Unsupported attack: {name}")
        targets = {
            "gps_spoofing": "TCU",
            "speed_spoofing": "VCU",
            "battery_soc_spoofing": "BMS",
            "unauthorized_acceleration": "VCU",
            "out_of_range_control": "VCU",
            "unauthorized_command": "VCU",
            "replay_control": "VCU",
            "cloud_update_attack": "OTA",
            "ecu_update_attack": "OTA",
        }
        blocked = self.reject_attack_attempt(name, target=targets[name])
        if blocked:
            reason = str(blocked["decision"]["reason"])
            return {
                "name": name,
                "execution_id": blocked["execution_id"],
                "topic": "ips/attack",
                "ecu": targets[name],
                "description": "IPS blocked this controlled scenario before execution.",
                "published": False,
                "detected": True,
                "defended": True,
                "status": "blocked",
                "defense_reason": reason,
                "timestamp": blocked["timestamp"],
                "state_changed": False,
            }
        sequence = self.control_sequence + 1000

        if name == "gps_spoofing":
            assert self.data_attacker is not None
            scenario = self.data_attacker.gps_spoofing(sequence=1)
        elif name == "speed_spoofing":
            assert self.data_attacker is not None
            ground_truth = self.get_ground_truth()
            actual_speed = float((ground_truth or {}).get("speed_kmh", 0.0))
            spoofed_speed = max(actual_speed + 20.0, 25.0)
            self._speed_spoof_value = spoofed_speed
            self._speed_spoof_until = time.monotonic() + 3.0
            scenario = self.data_attacker.speed_spoofing(
                sequence=1,
                spoofed_speed_kmh=spoofed_speed,
            )
        elif name == "battery_soc_spoofing":
            assert self.data_attacker is not None
            scenario = self.data_attacker.battery_soc_spoofing(sequence=1)
        elif name == "unauthorized_acceleration":
            assert self.control_attacker is not None
            acceleration = self._start_unauthorized_acceleration()
            if not self._wait_for_acceleration_effect():
                self._unauthorized_acceleration = None
                raise RuntimeError("Unable to activate the bounded Traffic Manager attack effect.")
            scenario = self.control_attacker.unauthorized_acceleration(sequence=sequence)
        elif name == "out_of_range_control":
            assert self.control_attacker is not None
            scenario = self.control_attacker.out_of_range_control(sequence=sequence + 1)
        elif name == "unauthorized_command":
            assert self.control_attacker is not None
            scenario = self.control_attacker.unauthorized_command(sequence=sequence + 2)
        elif name == "replay_control":
            self.control_sequence += 1
            message = create_vcu_control_message(
                command="set_control",
                data={"throttle": 0.0, "brake": 0.0, "steer": 0.0},
                sequence=self.control_sequence,
                vehicle_id=VEHICLE_ID,
            )
            self.publisher.publish("secureev/vcu/control", message, qos=1)
            scenario = self.control_attacker.replay_control(message)
        elif name in {"cloud_update_attack", "ecu_update_attack"}:
            if self.ota is None:
                raise RuntimeError("OTA Manager is not available.")
            if name == "cloud_update_attack":
                trusted_package = b"SecureEV signed firmware package"
                trusted_signature = (
                    self.integrity_checker.sign_firmware_package(trusted_package)
                    if self.integrity_checker.firmware_verification_configured
                    else ""
                )
                scenario = self.firmware_attacker.cloud_update_attack(
                    "1.0.1", trusted_package, trusted_signature
                ) if trusted_signature else None
            else:
                scenario = self.firmware_attacker.ecu_update_attack(
                    "1.0.1", b"SecureEV local firmware package"
                )
            if scenario is None:
                event = {
                    "type": "integrity_finding",
                    "event_type": "firmware_integrity",
                    "attack_type": name,
                    "severity": "HIGH",
                    "detected": True,
                    "action": "update_rejected",
                    "reason": "Firmware signing key is not configured; update was rejected by default.",
                    "timestamp": time.time(),
                }
                self._emit(event)
                self.ota.reject_update(event["reason"])
                return {
                    "name": name,
                    "topic": "ota/firmware",
                    "ecu": "OTA",
                    "description": "Unsigned/tampered firmware update rejected.",
                    "published": True,
                    "detected": True,
                    "defended": True,
                    "defense_reason": event["reason"],
                    "timestamp": event["timestamp"],
                }

            self.ota.stage_update(scenario.version, scenario.package, scenario.signature)
            installed = self.ota.install_update()
            if installed:
                raise RuntimeError("Tampered firmware unexpectedly passed signature verification.")
            reason = self.ota.last_error or "Firmware signature verification failed; update rejected."
            self._emit(
                {
                    "type": "integrity_finding",
                    "event_type": "firmware_integrity",
                    "attack_type": name,
                    "severity": "HIGH",
                    "detected": True,
                    "action": "update_rejected",
                    "reason": reason,
                    "timestamp": time.time(),
                }
            )
            return {
                "name": name,
                "topic": "ota/firmware",
                "ecu": "OTA",
                "description": scenario.description,
                "published": True,
                "detected": True,
                "defended": True,
                "defense_reason": reason,
                "timestamp": time.time(),
            }
        else:
            raise ValueError(f"Unsupported attack: {name}")

        published = self.publisher.publish(scenario.topic, scenario.message, qos=1)
        outcome = self._await_attack_outcome(
            name,
            str(scenario.message.get("message_id", "")),
        ) if published else None
        result = {
            "name": scenario.name,
            "topic": scenario.topic,
            "ecu": getattr(scenario, "ecu", "VCU"),
            "description": scenario.description,
            "published": bool(published),
            "detected": bool(outcome and outcome.get("detected")),
            "defended": bool(outcome and outcome.get("defended")),
            "outcome_status": "confirmed" if outcome and outcome.get("defended") else "unconfirmed",
            "defense_reason": outcome.get("reason") if outcome else None,
            "timestamp": time.time(),
        }
        if name == "unauthorized_acceleration":
            ground_truth = self.get_ground_truth()
            result.update(
                {
                    "requested_target_speed_kmh": acceleration["target_speed_kmh"],
                    "actual_speed_before_kmh": acceleration["before_speed_kmh"],
                    "actual_speed_after_kmh": (
                        ground_truth["speed_kmh"] if ground_truth else None
                    ),
                    "attack_effect": "traffic_manager_target_speed",
                    "effect_duration_seconds": UNAUTHORIZED_ACCELERATION_DURATION_SECONDS,
                    "mitigation": "controlled_emergency_brake",
                }
            )
        if name == "speed_spoofing":
            ground_truth = self.get_ground_truth()
            result.update(
                {
                    "reported_speed_kmh": scenario.expected_value,
                    "trusted_speed_kmh": ground_truth["speed_kmh"]
                    if ground_truth
                    else None,
                    "attack_effect": "reported_telemetry_only",
                }
            )
        return result

    def _await_attack_outcome(
        self,
        name: str,
        message_id: str,
        timeout: float = 2.0,
    ) -> dict[str, Any] | None:
        """Wait briefly for the subscriber-side decision on this exact packet."""
        deadline = time.monotonic() + timeout
        with self._attack_condition:
            while True:
                if name in {"gps_spoofing", "speed_spoofing", "battery_soc_spoofing"}:
                    outcome = self._telemetry_outcomes.get(message_id)
                    if outcome is not None and outcome.get("detected"):
                        return {"detected": True, "defended": True, "reason": outcome["reason"]}
                else:
                    outcome = self._control_outcomes.get(message_id)
                    if outcome is not None and outcome.get("action") == "BLOCK":
                        return {"detected": True, "defended": True, "reason": outcome["reason"]}

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._attack_condition.wait(remaining)
