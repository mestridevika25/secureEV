"""
attack_manager.py

SecureEV Phase 6A - Red Team attack orchestration.

The AttackManager is intentionally small at this stage.  It keeps the Red
Team side separate from the MQTT transport and provides a repeatable place to
record which controlled attacks were launched and whether they were accepted
by the transport layer.

Security verification remains the responsibility of the Blue Team Security
Gateway in Phase 5.
"""

from __future__ import annotations

from dataclasses import dataclass
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event, RLock
from time import time
from typing import Any
from uuid import uuid4

from blue_team.detection_engine import DetectionEngine
from red_team.control_injection import AttackScenario, ControlInjectionAttacker
from red_team.attacks.cloud_update import CloudUpdateAttack
from red_team.attacks.ecu_update_threat import ECUUpdateThreatAttack
from red_team.attacks.unlock_lock import UnlockLockAttack
from red_team.attacks.geolocation_spoofing import GeolocationSpoofingAttack
from red_team.attacks.vehicle_flag_charging import VehicleFlagChargingAttack
from red_team.attacks.dashcam_rear_camera import DashCamRearCameraAttack
from red_team.attacks.self_driving_control import SelfDrivingControlAttack
from red_team.attacks.maintenance_log_manipulation import MaintenanceLogManipulationAttack


# Requests resolve only through this source-controlled registry.
ATTACK_REGISTRY = {
    CloudUpdateAttack.attack_id: CloudUpdateAttack,
    ECUUpdateThreatAttack.attack_id: ECUUpdateThreatAttack,
    UnlockLockAttack.attack_id: UnlockLockAttack,
    GeolocationSpoofingAttack.attack_id: GeolocationSpoofingAttack,
    VehicleFlagChargingAttack.attack_id: VehicleFlagChargingAttack,
    DashCamRearCameraAttack.attack_id: DashCamRearCameraAttack,
    SelfDrivingControlAttack.attack_id: SelfDrivingControlAttack,
    MaintenanceLogManipulationAttack.attack_id: MaintenanceLogManipulationAttack,
}


@dataclass(frozen=True)
class AttackRecord:
    """Audit record for one launched Red Team scenario."""

    name: str
    topic: str
    expected_reason: str
    published: bool
    description: str


class AttackManager:
    """Run and record controlled Red Team attack scenarios."""

    def __init__(self, attacker: ControlInjectionAttacker) -> None:
        if attacker is None:
            raise ValueError("attacker cannot be None.")

        self.attacker = attacker
        self.records: list[AttackRecord] = []

    def launch(self, scenario: AttackScenario) -> bool:
        """Publish one attack and retain a local audit record."""
        published = self.attacker.publish_attack(scenario)

        self.records.append(
            AttackRecord(
                name=scenario.name,
                topic=scenario.topic,
                expected_reason=scenario.expected_reason,
                published=published,
                description=scenario.description,
            )
        )

        return published

    def successful_launches(self) -> int:
        return sum(1 for record in self.records if record.published)

    def failed_launches(self) -> int:
        return sum(1 for record in self.records if not record.published)

    def summary(self) -> list[dict[str, Any]]:
        return [
            {
                "name": record.name,
                "topic": record.topic,
                "expected_reason": record.expected_reason,
                "published": record.published,
                "description": record.description,
            }
            for record in self.records
        ]


class AttackExecutionManager:
    """Allowlisted, asynchronous execution for dashboard attack modules."""

    def __init__(self, event_callback=None, attack_dependencies: dict[str, dict[str, Any]] | None = None) -> None:
        self._lock = RLock()
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="secureev-attack")
        self._executions: dict[str, dict[str, Any]] = {}
        self._active: str | None = None
        self._futures: dict[str, Future] = {}
        self._cancel_events: dict[str, Event] = {}
        self._event_callback = event_callback
        self._detection_engine = DetectionEngine()
        self._attack_dependencies = {
            attack_id: dict(dependencies)
            for attack_id, dependencies in (attack_dependencies or {}).items()
        }

    @staticmethod
    def catalogue() -> list[dict[str, str]]:
        return [
            {"attack_id": cls.attack_id, "name": cls.display_name,
             "description": cls.description, "target": cls.target}
            for cls in ATTACK_REGISTRY.values()
        ]

    def start(self, attack_id: str, params: dict[str, Any], runtime: Any) -> dict[str, Any]:
        attack = ATTACK_REGISTRY.get(attack_id)
        if attack is None:
            raise ValueError(f"Unknown attack ID: {attack_id}")
        normalized = attack.validate(params)
        with self._lock:
            if self._active is not None:
                raise RuntimeError("Another dashboard attack is already running.")
            ips = getattr(runtime, "intrusion_prevention", None)
            decision = (
                ips.inspect_attack_attempt(attack_id)
                if ips is not None and callable(getattr(ips, "inspect_attack_attempt", None))
                else None
            )
            execution_id = str(uuid4())
            record = {
                "execution_id": execution_id, "attack_id": attack_id,
                "name": attack.display_name, "target": attack.target,
                "description": attack.description,
                "status": "blocked" if decision else "running",
                "started_at": time(), "parameters": normalized,
                "result": None, "error": None,
            }
            self._executions[execution_id] = record
            if decision:
                reason = str(decision["reason"])
                record.update(
                    finished_at=time(),
                    result={
                        "attack_id": attack_id,
                        "status": "blocked",
                        "target": attack.target,
                        "message": reason,
                        "details": {
                            "protection_mode": "enforce",
                            "ips_action": "BLOCK",
                            "ips_rule": decision["rule"],
                            "attack_executed": False,
                            "state_changed": False,
                        },
                    },
                )
                self._publish(record)
                if self._event_callback:
                    self._event_callback({
                        "type": "ids_detection",
                        "event_type": "ids_detection",
                        "timestamp": record["finished_at"],
                        "detected": True,
                        "execution_id": execution_id,
                        "attack_id": attack_id,
                        "attack_type": "controlled_attack_attempt",
                        "ecu": attack.target,
                        "field": "attack_execution",
                        "severity": "HIGH",
                        "reason": reason,
                        "evidence": {
                            "ips_rule": decision["rule"],
                            "attack_executed": False,
                            "state_changed": False,
                        },
                        "mitigation_status": "blocked_by_ips",
                    })
                    self._event_callback({
                        "type": "response_action",
                        "event_type": "response",
                        "timestamp": record["finished_at"],
                        "execution_id": execution_id,
                        "action": "block_attack",
                        "ecu": attack.target,
                        "attack_type": "controlled_attack_attempt",
                        "severity": "HIGH",
                        "executed": True,
                        "reason": reason,
                    })
                return dict(record)
            self._active = execution_id
            cancel_event = Event()
            self._cancel_events[execution_id] = cancel_event
            self._publish(record)
            self._futures[execution_id] = self._pool.submit(
                self._run, execution_id, attack, runtime, normalized, cancel_event
            )
            return dict(record)

    def set_protection_mode(self, runtime: Any, mode: str) -> str:
        """Change mode atomically with attack launch and only when idle."""
        ips = getattr(runtime, "intrusion_prevention", None)
        if ips is None or not callable(getattr(ips, "set_mode", None)):
            raise RuntimeError("Runtime IPS controls are unavailable.")
        with self._lock:
            if self._active is not None:
                raise RuntimeError("Stop the active attack before changing IPS mode.")
            return ips.set_mode(mode)

    def _run(
        self,
        execution_id: str,
        attack: Any,
        runtime: Any,
        params: dict[str, Any],
        cancel_event: Event,
    ) -> None:
        try:
            context = runtime if getattr(attack, "uses_runtime_context", False) else runtime.ota
            dependencies = self._attack_dependencies.get(attack.attack_id, {})
            if getattr(attack, "supports_cancellation", False):
                result = attack.execute(context, params, cancel_event=cancel_event, **dependencies).as_dict()
            elif attack.attack_id in {
                "cloud_update", "geolocation_spoofing", "unlock_lock",
                "vehicle_flag_charging",
            }:
                result = attack.execute(
                    context, params, execution_id=execution_id, **dependencies
                ).as_dict()
            else:
                result = attack.execute(context, params, **dependencies).as_dict()
            status = result["status"]
            error = None
            detector = getattr(runtime, "detection_engine", self._detection_engine)
            finding = detector.inspect_attack_execution(
                execution_id, attack.attack_id, result
            )
            report_finding = getattr(runtime, "report_ids_finding", None)
            if finding is not None and callable(report_finding):
                try:
                    report_finding(finding)
                except Exception as exc:
                    result.setdefault("details", {})["ids_reporting_error"] = str(exc)
                    self._publish({
                        "type": "runtime_error",
                        "stage": "ids_reporting",
                        "execution_id": execution_id,
                        "error": str(exc),
                        "timestamp": time(),
                    })
        except Exception as exc:
            result, status, error = None, "failed", str(exc)
        with self._lock:
            record = self._executions[execution_id]
            record.update(status=status, result=result, error=error, finished_at=time())
            self._active = None
            self._publish(record)

    def stop(self, execution_id: str) -> bool | None:
        """Request cooperative cancellation; return None for unknown IDs."""
        with self._lock:
            record = self._executions.get(execution_id)
            if record is None:
                return None
            if record.get("status") != "running":
                return False
            attack = ATTACK_REGISTRY.get(str(record.get("attack_id")))
            if attack is None or not getattr(attack, "supports_cancellation", False):
                return False
            cancel_event = self._cancel_events.get(execution_id)
            if cancel_event is None:
                return False
            cancel_event.set()
            return True

    def _publish(self, record: dict[str, Any]) -> None:
        if self._event_callback:
            self._event_callback({"type": "attack_execution", "execution": dict(record)})

    def status(self, execution_id: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._executions.get(execution_id)
            return dict(record) if record else None

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in list(self._executions.values())[-limit:][::-1]]

    def restore_history(self, records: list[dict[str, Any]]) -> None:
        """Restore terminal executions from persisted audit records.

        Incomplete records are deliberately ignored: after a process restart
        there is no worker left to finish them, so presenting them as running
        would be misleading.
        """
        terminal_statuses = {"completed", "failed", "blocked"}
        with self._lock:
            for saved in records:
                record = dict(saved)
                if record.get("status") not in terminal_statuses:
                    continue
                execution_id = record.get("execution_id")
                attack_id = record.get("attack_id")
                attack = ATTACK_REGISTRY.get(str(attack_id))
                if not execution_id or attack is None:
                    continue
                record.setdefault("name", attack.display_name)
                record.setdefault("target", attack.target)
                record.setdefault("description", attack.description)
                record.setdefault("parameters", {})
                record.setdefault("result", None)
                record.setdefault("error", None)
                self._executions[str(execution_id)] = record
            self._active = None
