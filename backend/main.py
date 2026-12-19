"""FastAPI application for the SecureEV live dashboard."""

from __future__ import annotations

import asyncio
import csv
import copy
import io
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select

from backend.runtime import SecureEVRuntime
from blockchain.events import audit_record_digest, security_event_digest
from blockchain.worker import BlockchainAnchorWorker
from red_team.attack_manager import AttackExecutionManager
from red_team.maintenance_audit import DatabaseMaintenanceAuditAdapter
from red_team.maintenance_service import MaintenanceLogService
from red_team.data_integrity_attacks import maintenance_log_manipulation
from database.db import SessionLocal, init_db
from database.models import (
    AttackRecord,
    BlockchainAnchorRecord,
    MaintenanceAuditRecord,
    MaintenanceLogRecord,
    MaintenanceRecord,
    RecoveryRecord,
    ResponseRecord,
    SecurityEventRecord,
    TelemetryRecord,
)

VEHICLE_ID = "SEV-001"
UNPROTECTED_ATTACK_EFFECTS = {
    "gps_spoofing": "False GPS data could be accepted as trusted position telemetry.",
    "speed_spoofing": "False speed data could be trusted by downstream vehicle logic or displays.",
    "battery_soc_spoofing": "False battery state-of-charge data could be trusted by downstream consumers.",
    "unauthorized_acceleration": "An unauthorized acceleration command could reach downstream VCU control checks.",
    "out_of_range_control": "An out-of-range control command could reach downstream VCU control checks.",
    "unauthorized_command": "An unauthorized command could reach downstream VCU command handling.",
    "replay_control": "A previously observed control message could be accepted if replay checks were absent.",
    "cloud_update_attack": "A tampered cloud firmware package could be installed without signature verification.",
    "ecu_update_attack": "A forged ECU firmware package could be installed without signature verification.",
    "maintenance_log_manipulation": "Modified maintenance data could remain in the database without a tamper alert.",
}


class ControlRequest(BaseModel):
    throttle: float = Field(default=0.0, ge=0.0, le=1.0)
    brake: float = Field(default=0.0, ge=0.0, le=1.0)
    steer: float = Field(default=0.0, ge=-1.0, le=1.0)

    @field_validator("throttle", "brake", "steer")
    @classmethod
    def finite_numbers(cls, value: float) -> float:
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("Control values must be finite numbers.")
        return value


class AttackRequest(BaseModel):
    name: str = Field(min_length=2, max_length=96)


class AttackExecutionRequest(BaseModel):
    parameters: dict[str, Any] = Field(default_factory=dict)


class ProtectionModeRequest(BaseModel):
    mode: Literal["monitor", "enforce"]


class AutonomousRequest(BaseModel):
    target_speed_kmh: float = Field(default=28.0, ge=5.0, le=60.0)


class SecureEVService:
    """Application state shared by REST, WebSocket and database layers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.runtime = SecureEVRuntime(event_callback=self.handle_runtime_event)
        self.blockchain_worker = BlockchainAnchorWorker()
        self.integrity_checker = self.runtime.integrity_checker
        self.attack_manager = AttackExecutionManager(
            event_callback=self.handle_runtime_event,
            attack_dependencies={
                "maintenance_log_manipulation": {
                    "maintenance_service": MaintenanceLogService(
                        audit_adapter=DatabaseMaintenanceAuditAdapter(),
                    ),
                }
            },
        )
        self.attack_executions: list[dict[str, Any]] = []
        self.current_telemetry: dict[str, dict[str, Any]] = {}
        self.alerts: list[dict[str, Any]] = []
        self.attack_history: list[dict[str, Any]] = []
        self.response_history: list[dict[str, Any]] = []
        self.security_events: list[dict[str, Any]] = []
        self.recovery_history: list[dict[str, Any]] = []
        self.max_history = 300
        self._last_db_telemetry_time: dict[str, float] = {}
        self.telemetry_db_interval = 1.0

    def hydrate_from_db(self) -> None:
        """Load persisted history without treating old alerts as active threats."""
        with self._lock, SessionLocal() as db:
            attacks = list(db.scalars(select(AttackRecord).order_by(AttackRecord.id.desc()).limit(self.max_history)))
            responses = list(db.scalars(select(ResponseRecord).order_by(ResponseRecord.id.desc()).limit(self.max_history)))
            security = list(db.scalars(select(SecurityEventRecord).order_by(SecurityEventRecord.id.desc()).limit(self.max_history)))
            recovery = list(db.scalars(select(RecoveryRecord).order_by(RecoveryRecord.id.desc()).limit(self.max_history)))

            self.attack_history = [
                {
                    "id": row.id,
                    "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
                    "name": row.name,
                    "target_ecu": row.target_ecu,
                    "topic": row.topic,
                    "status": row.status,
                    "description": row.description,
                    "details": row.details,
                    **((row.details or {}).copy() if isinstance(row.details, dict) else {}),
                }
                for row in reversed(attacks)
            ]
            persisted_executions = []
            for row in reversed(attacks):
                details = row.details if isinstance(row.details, dict) else {}
                if details.get("execution_id"):
                    execution = dict(details)
                    execution.setdefault("attack_id", row.name)
                    execution.setdefault("status", row.status)
                    if execution.get("finished_at") is None and details.get("timestamp") is not None:
                        execution["finished_at"] = details["timestamp"]
                    persisted_executions.append(execution)
            self.attack_manager.restore_history(persisted_executions)
            self.attack_executions = self.attack_manager.history(limit=50)
            self.response_history = [
                {
                    "id": row.id,
                    "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
                    "action": row.action,
                    "ecu": row.ecu,
                    "attack_type": row.attack_type,
                    "severity": row.severity,
                    "executed": row.executed,
                    "reason": row.reason,
                    "execution_id": row.execution_id,
                }
                for row in reversed(responses)
            ]
            self.security_events = [self._security_row(row) for row in reversed(security)]
            self.alerts = []
            self.recovery_history = [
                {
                    "id": row.id,
                    "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
                    "vehicle_id": row.vehicle_id,
                    "status": row.status,
                    "restored_ecus": row.restored_ecus,
                    "details": row.details,
                }
                for row in reversed(recovery)
            ]

    @staticmethod
    def _security_row(row: SecurityEventRecord) -> dict[str, Any]:
        details = row.details or {}
        return {
            "id": row.id,
            "event_id": details.get("event_id"),
            "timestamp": details.get("timestamp") or time.time(),
            "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
            "type": "security_event",
            "event_type": row.event_type,
            "severity": row.severity,
            "ecu": row.ecu,
            "attack_type": row.attack_type,
            "action": row.action,
            "reason": row.reason,
            "execution_id": details.get("execution_id"),
            "details": details,
        }

    def _append(self, target: list[dict[str, Any]], item: dict[str, Any]) -> None:
        with self._lock:
            target.append(dict(item))
            if len(target) > self.max_history:
                del target[:-self.max_history]

    def handle_runtime_event(self, event: dict[str, Any]) -> None:
        event_type = event.get("type")
        if event_type in {
            "ids_detection",
            "security_gateway",
            "telemetry_finding",
            "telemetry_quarantined",
            "integrity_finding",
        }:
            event = {
                **event,
                "event_id": str(event.get("event_id") or uuid.uuid4()),
            }
        if event_type == "attack_execution":
            execution = dict(event.get("execution") or {})
            with self._lock:
                self.attack_executions = [
                    item for item in self.attack_executions
                    if item.get("execution_id") != execution.get("execution_id")
                ]
                self.attack_executions.append(execution)
                self.attack_executions = self.attack_executions[-50:]
            if execution.get("status") in {"completed", "failed", "blocked"}:
                self.record_attack({
                    "name": execution.get("attack_id"),
                    "ecu": execution.get("target"),
                    "description": execution.get("description"),
                    "status": execution.get("status"),
                    "execution_id": execution.get("execution_id"),
                    "attack_id": execution.get("attack_id"),
                    "parameters": execution.get("parameters"),
                    "result": execution.get("result"),
                    "error": execution.get("error"),
                    "started_at": execution.get("started_at"),
                    "finished_at": execution.get("finished_at"),
                    "timestamp": execution.get("finished_at"),
                })
            return
        if event_type == "telemetry":
            self.record_telemetry(str(event.get("topic", "")), dict(event.get("payload") or {}))
            return

        if event_type == "ids_detection":
            item = {**event, "type": "security_event"}
            self._append(self.alerts, item)
            self._append(self.security_events, item)
            self._persist_security_event(item)
            return

        if event_type == "security_gateway":
            severity = "HIGH" if event.get("action") == "BLOCK" else "INFO"
            item = {
                **event,
                "type": "security_event",
                "event_type": "gateway",
                "severity": severity,
                "attack_type": "control_injection" if event.get("action") == "BLOCK" else None,
            }
            self._append(self.security_events, item)
            self._persist_security_event(item)
            if event.get("action") == "BLOCK":
                self._append(self.alerts, item)
            return

        if event_type == "telemetry_finding" and event.get("detected"):
            self._append(self.alerts, event)
            self._append(self.security_events, event)
            self._persist_security_event(event)
            return

        # Keep the active branch's telemetry quarantine and integrity response
        # reporting while routing attack executions through the recovered API.
        if event_type == "telemetry_quarantined":
            item = {**event, "type": "security_event", "severity": "HIGH"}
            self._append(self.security_events, item)
            self._persist_security_event(item)
            return

        if event_type == "integrity_finding" and event.get("detected"):
            self._append(self.alerts, event)
            self._append(self.security_events, event)
            self._persist_security_event(event)
            response = {
                "type": "response_action",
                "timestamp": event.get("timestamp", time.time()),
                "action": str(event.get("action", "integrity_rejected")),
                "ecu": str(event.get("ecu") or ("DB" if "maintenance" in str(event.get("event_type")) else "OTA")),
                "attack_type": str(event.get("attack_type", "integrity_violation")),
                "severity": str(event.get("severity", "HIGH")),
                "executed": True,
                "reason": str(event.get("reason", "Integrity policy rejected the change.")),
            }
            self._append(self.response_history, response)
            self._persist_response(response)
            return

        if event_type == "response_action":
            if event.get("action") in {"isolate_ecu", "mark_untrusted"}:
                with self._lock:
                    self.current_telemetry.pop(str(event.get("ecu", "")).upper(), None)
            self._append(self.response_history, event)
            self._persist_response(event)
            return

        if event_type == "recovery":
            item = {
                **event,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "vehicle_id": VEHICLE_ID,
            }
            self._append(self.recovery_history, item)
            with SessionLocal() as db:
                db.add(
                    RecoveryRecord(
                        vehicle_id=VEHICLE_ID,
                        status=str(item.get("status", "RECOVERED")),
                        restored_ecus=sorted(self.runtime.get_ecu_status().keys()),
                        details=item,
                    )
                )
                db.commit()

    def record_telemetry(self, topic: str, payload: dict[str, Any]) -> None:
        ecu = str(payload.get("ecu", "UNKNOWN")).upper()
        item = {
            "topic": topic,
            "vehicle_id": payload.get("vehicle_id"),
            "ecu": ecu,
            "message_id": payload.get("message_id"),
            "sequence": payload.get("sequence"),
            "timestamp": payload.get("timestamp", time.time()),
            "data": payload.get("data", {}),
        }
        with self._lock:
            self.current_telemetry[ecu] = item
        now = time.time()
        if now - self._last_db_telemetry_time.get(ecu, 0.0) >= self.telemetry_db_interval:
            self._persist_telemetry(item)
            self._last_db_telemetry_time[ecu] = now

    def record_attack(self, item: dict[str, Any]) -> None:
        self._append(self.attack_history, item)
        with SessionLocal() as db:
            db.add(
                AttackRecord(
                    name=item["name"],
                    target_ecu=item.get("ecu"),
                    topic=item.get("topic"),
                    status=item.get("status") or ("published" if item.get("published") else "failed"),
                    description=item.get("description"),
                    details=item,
                )
            )
            db.commit()

    @staticmethod
    def add_attack_comparison(result: dict[str, Any]) -> dict[str, Any]:
        detected = bool(result.get("detected"))
        defended = bool(result.get("defended"))
        published = bool(result.get("published"))
        status = (
            "BLOCKED_BY_IPS" if result.get("status") == "blocked"
            else "FAILED" if not published else "BLOCKED_OR_MITIGATED" if defended
            else "DETECTED_MITIGATION_UNCONFIRMED" if detected else "OUTCOME_UNCONFIRMED"
        )
        result["comparison"] = {
            "protected": {
                "status": status, "detected": detected, "defended": defended,
                "evidence": str(result.get("defense_reason") or result.get("reason") or "No confirmed detection or mitigation was returned."),
            },
            "without_defense": {
                "status": "COUNTERFACTUAL_NOT_RUN",
                "expected_effect": UNPROTECTED_ATTACK_EFFECTS.get(
                    str(result.get("name", "")),
                    "The attack may pass without its corresponding defense; downstream impact is not simulated.",
                ),
            },
            "note": (
                "Only the protected attack was run. The no-defense result is a "
                "scenario-based counterfactual; protections were not disabled."
            ),
        }
        return result

    def launch_attack(self, name: str) -> dict[str, Any]:
        name = name.strip().lower()
        if name == "maintenance_log_manipulation":
            blocked = self.runtime.reject_attack_attempt(name, target="DB")
            if blocked:
                reason = str(blocked["decision"]["reason"])
                return self.add_attack_comparison({
                    "name": name,
                    "execution_id": blocked["execution_id"],
                    "topic": "ips/attack",
                    "ecu": "DB",
                    "description": "IPS blocked this controlled scenario before execution.",
                    "published": False,
                    "detected": True,
                    "defended": True,
                    "status": "blocked",
                    "defense_reason": reason,
                    "timestamp": blocked["timestamp"],
                    "state_changed": False,
                })
        if name != "maintenance_log_manipulation":
            return self.add_attack_comparison(self.runtime.launch_attack(name))
        with SessionLocal() as db:
            rows = list(db.scalars(select(MaintenanceLogRecord).order_by(MaintenanceLogRecord.id)))
            if not rows:
                entry = self.integrity_checker.create_log_entry(
                    entry_id="maintenance-baseline",
                    recorded_at=datetime.now(timezone.utc).isoformat(),
                    data={"inspection": "passed", "source": "service"},
                    previous_hash="0" * 64,
                )
                db.add(MaintenanceLogRecord(**entry))
                db.commit()
                rows = list(db.scalars(select(MaintenanceLogRecord).order_by(MaintenanceLogRecord.id)))
            records = [
                {"entry_id": row.entry_id, "recorded_at": row.recorded_at,
                 "data": dict(row.data), "previous_hash": row.previous_hash,
                 "record_hash": row.record_hash}
                for row in rows
            ]
            tampered = copy.deepcopy(records[-1])
            details = maintenance_log_manipulation(tampered)
            chain_valid = self.integrity_checker.verify_log_chain(records)
            candidate = list(records)
            candidate[-1] = tampered
            tampered_valid = self.integrity_checker.verify_log_chain(candidate)
        detected = chain_valid and not tampered_valid
        event = {
            "type": "integrity_finding", "event_type": "maintenance_log_integrity",
            "attack_type": name, "severity": "HIGH", "detected": detected,
            "action": "tampering_detected" if detected else "no_tampering_detected",
            "reason": "Maintenance log hash chain verification failed." if detected else "Maintenance log chain verified.",
            "timestamp": time.time(), **details, "record_preserved": True,
            "tampered_chain_valid": tampered_valid,
        }
        self.handle_runtime_event(event)
        return self.add_attack_comparison({
            "name": name, "topic": "database/maintenance_logs", "ecu": "DB",
            "description": details["description"], "published": True,
            "detected": detected, "defended": detected, "reason": event["reason"],
            "timestamp": event["timestamp"],
        })

    def _persist_telemetry(self, item: dict[str, Any]) -> None:
        with SessionLocal() as db:
            db.add(
                TelemetryRecord(
                    vehicle_id=str(item.get("vehicle_id") or VEHICLE_ID),
                    ecu=str(item["ecu"]),
                    topic=str(item["topic"]),
                    message_id=item.get("message_id"),
                    sequence=item.get("sequence"),
                    source_timestamp=item.get("timestamp"),
                    data=dict(item.get("data") or {}),
                )
            )
            db.commit()

    def _persist_security_event(self, event: dict[str, Any]) -> None:
        with SessionLocal() as db:
            record = SecurityEventRecord(
                event_type=str(event.get("event_type") or event.get("type") or "security"),
                severity=str(event.get("severity", "INFO")),
                ecu=event.get("ecu"),
                attack_type=event.get("attack_type"),
                action=event.get("action"),
                reason=event.get("reason"),
                details=dict(event),
            )
            db.add(record)
            db.flush()
            event_id = str(event["event_id"])
            db.add(
                BlockchainAnchorRecord(
                    event_id=event_id,
                    source_type="security_event",
                    security_event_id=record.id,
                    event_digest=security_event_digest(record, event_id),
                )
            )
            db.commit()

    def _persist_response(self, event: dict[str, Any]) -> None:
        with SessionLocal() as db:
            record = ResponseRecord(
                action=str(event.get("action", "unknown")),
                ecu=str(event.get("ecu", "UNKNOWN")),
                attack_type=str(event.get("attack_type", "unknown")),
                severity=str(event.get("severity", "INFO")),
                executed=bool(event.get("executed")),
                reason=str(event.get("reason", "")),
                execution_id=event.get("execution_id"),
            )
            db.add(record)
            db.flush()
            event_id = str(uuid.uuid4())
            db.add(
                BlockchainAnchorRecord(
                    event_id=event_id,
                    source_type="response",
                    response_id=record.id,
                    event_digest=audit_record_digest(record, event_id, "response"),
                )
            )
            db.commit()

    def snapshot(self) -> dict[str, Any]:
        state = self.runtime.get_state_snapshot()
        ground_truth = self.runtime.get_ground_truth()
        risk = self._risk_status()
        with self._lock:
            telemetry = dict(self.current_telemetry)
            alerts = list(self.alerts[-50:])
            events = list(self.security_events[-50:])
            attacks = list(self.attack_history[-50:])
            responses = list(self.response_history[-50:])
            recovery = list(self.recovery_history[-20:])
            executions = [dict(item) for item in self.attack_executions]
        return {
            "timestamp": time.time(),
            "runtime": self.runtime.get_runtime_status(),
            "vehicle": {
                "id": VEHICLE_ID,
                "status": "ONLINE" if self.runtime.running else "OFFLINE",
                **state,
                "ground_truth": ground_truth,
            },
            "ecus": self.runtime.get_ecu_status(),
            "telemetry": telemetry,
            "security": {"risk": risk, "alerts": alerts, "recent_events": events},
            "attacks": attacks,
            "attack_executions": executions,
            "responses": responses,
            "recovery": recovery,
        }

    def _risk_status(self) -> dict[str, Any]:
        with self._lock:
            critical = sum(1 for x in self.alerts if str(x.get("severity", "")).upper() == "CRITICAL")
            high = sum(1 for x in self.alerts if str(x.get("severity", "")).upper() == "HIGH")
        score = min(100, critical * 60 + high * 25)
        level = "CRITICAL" if critical else "HIGH" if high else "LOW"
        return {"score": score, "level": level, "critical": critical, "high": high}

    def clear_live_alerts_after_recovery(self) -> None:
        with self._lock:
            self.alerts.clear()

    def evaluation(self) -> dict[str, Any]:
        with SessionLocal() as db:
            attacks = db.scalar(select(func.count()).select_from(AttackRecord)) or 0
            telemetry = db.scalar(select(func.count()).select_from(TelemetryRecord)) or 0
            security = db.scalar(select(func.count()).select_from(SecurityEventRecord)) or 0
            responses = db.scalar(select(func.count()).select_from(ResponseRecord)) or 0
            executed_responses = db.scalar(
                select(func.count()).select_from(ResponseRecord).where(ResponseRecord.executed.is_(True))
            ) or 0
            recovered = db.scalar(select(func.count()).select_from(RecoveryRecord)) or 0

        return {
            "generated_at": time.time(),
            "attacks_launched": attacks,
            "telemetry_records": telemetry,
            "security_events": security,
            "responses_recorded": responses,
            "responses_executed": executed_responses,
            "recovery_events": recovered,
            "runtime_running": self.runtime.running,
            "false_positive_rate": None,
            "detection_time_ms": None,
            "response_time_ms": None,
            "recovery_time_ms": None,
            "note": "Timing and false-positive metrics require a labeled benchmark run; they are not inferred from raw history.",
        }


service = SecureEVService()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    service.hydrate_from_db()
    service.blockchain_worker.start()
    yield
    service.blockchain_worker.stop()
    if service.runtime.running:
        service.runtime.stop()


app = FastAPI(title="SecureEV API", version="1.3.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "secureev-api", "runtime_running": service.runtime.running, "timestamp": time.time()}


@app.get("/snapshot")
def snapshot() -> dict[str, Any]:
    return service.snapshot()


@app.get("/vehicle/state")
def vehicle_state() -> dict[str, Any]:
    return service.snapshot()["vehicle"]


@app.get("/vehicle/telemetry")
def vehicle_telemetry() -> dict[str, Any]:
    return service.current_telemetry


@app.get("/ecus")
def ecus() -> dict[str, Any]:
    return {"ecus": service.runtime.get_ecu_status()}


@app.get("/security/alerts")
def security_alerts(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    return service.alerts[-limit:]


@app.get("/security/status")
def security_status() -> dict[str, Any]:
    return {"risk": service._risk_status(), "runtime": service.runtime.get_runtime_status()}


@app.get("/blockchain/status")
def blockchain_status() -> dict[str, Any]:
    return service.blockchain_worker.status()


@app.get("/blockchain/anchors")
def blockchain_anchors(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        rows = list(
            db.execute(
                select(BlockchainAnchorRecord, SecurityEventRecord, ResponseRecord)
                .outerjoin(
                    SecurityEventRecord,
                    BlockchainAnchorRecord.security_event_id == SecurityEventRecord.id,
                )
                .outerjoin(
                    ResponseRecord,
                    BlockchainAnchorRecord.response_id == ResponseRecord.id,
                )
                .order_by(BlockchainAnchorRecord.id.desc())
                .limit(limit)
            )
        )
    anchors = []
    for anchor, security_event, response in reversed(rows):
        if anchor.source_type == "security_event" and security_event is not None:
            event_type = security_event.event_type
            severity = security_event.severity
            ecu = security_event.ecu
            attack_type = security_event.attack_type
            action = security_event.action
            execution_id = (security_event.details or {}).get("execution_id")
        elif anchor.source_type == "response" and response is not None:
            event_type = "response_action"
            severity = response.severity
            ecu = response.ecu
            attack_type = response.attack_type
            action = response.action
            execution_id = response.execution_id
        else:
            raise RuntimeError(
                f"Blockchain outbox row {anchor.id} references an unsupported or missing audit record."
            )
        anchors.append({
            "event_id": anchor.event_id,
            "digest": anchor.event_digest,
            "status": anchor.status,
            "event_type": event_type,
            "severity": severity,
            "ecu": ecu,
            "attack_type": attack_type,
            "action": action,
            "execution_id": execution_id,
            "transaction_hash": anchor.transaction_hash,
            "block_number": anchor.block_number,
            "created_at": anchor.created_at.isoformat() if anchor.created_at else None,
            "anchored_at": anchor.anchored_at.isoformat() if anchor.anchored_at else None,
            "last_error": anchor.last_error,
        })
    return anchors


@app.get("/blockchain/anchors/{event_id}/verify")
def verify_blockchain_anchor(event_id: str) -> dict[str, Any]:
    try:
        return service.blockchain_worker.verify(event_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/security/integrity")
def security_integrity() -> dict[str, Any]:
    with SessionLocal() as db:
        records = list(db.scalars(select(MaintenanceLogRecord).order_by(MaintenanceLogRecord.id)))
    chain = [
        {"entry_id": row.entry_id, "recorded_at": row.recorded_at, "data": row.data,
         "previous_hash": row.previous_hash, "record_hash": row.record_hash}
        for row in records
    ]
    status = service.runtime.get_runtime_status()
    return {
        "firmware_signature_configured": service.integrity_checker.firmware_verification_configured,
        "maintenance_log_chain_valid": service.integrity_checker.verify_log_chain(chain) if chain else None,
        "untrusted_ecus": status.get("integrity", {}).get("untrusted_ecus", []),
    }


@app.get("/attacks")
def attacks(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    return service.attack_history[-limit:]


@app.get("/attacks/catalogue")
def attack_catalogue() -> list[dict[str, str]]:
    return service.attack_manager.catalogue()


@app.post("/attacks/{attack_id}/executions", status_code=202)
def start_attack_execution(attack_id: str, request: AttackExecutionRequest) -> dict[str, Any]:
    try:
        if not service.runtime.running:
            raise RuntimeError("Start the SecureEV runtime before launching attacks.")
        return service.attack_manager.start(attack_id, request.parameters, service.runtime)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/attacks/executions")
def attack_execution_history(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    return service.attack_manager.history(limit)


@app.get("/attacks/executions/{execution_id}")
def attack_execution_status(execution_id: str) -> dict[str, Any]:
    execution = service.attack_manager.status(execution_id)
    if execution is None:
        raise HTTPException(status_code=404, detail="Attack execution not found.")
    return execution


@app.post("/attacks/executions/{execution_id}/stop")
def stop_attack_execution(execution_id: str) -> dict[str, Any]:
    stopped = service.attack_manager.stop(execution_id)
    if stopped is None:
        raise HTTPException(status_code=404, detail="Attack execution not found.")
    if not stopped:
        raise HTTPException(status_code=409, detail="Execution is not running or does not support cancellation.")
    return {"ok": True, "execution_id": execution_id, "message": "Cancellation requested."}


@app.get("/responses")
def responses(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
    return service.response_history[-limit:]


@app.get("/runtime/status")
def runtime_status() -> dict[str, Any]:
    return service.runtime.get_runtime_status()


@app.get("/security/protection-mode")
def protection_mode() -> dict[str, str]:
    return {"mode": service.runtime.intrusion_prevention.mode}


@app.put("/security/protection-mode")
def set_protection_mode(request: ProtectionModeRequest) -> dict[str, str]:
    try:
        mode = service.attack_manager.set_protection_mode(
            service.runtime, request.mode
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"mode": mode}


@app.post("/runtime/start")
def runtime_start() -> dict[str, Any]:
    ok, message = service.runtime.start()
    if not ok:
        raise HTTPException(status_code=503, detail=message)
    return {"ok": True, "message": message}


@app.post("/runtime/stop")
def runtime_stop() -> dict[str, Any]:
    ok, message = service.runtime.stop()
    return {"ok": ok, "message": message}


@app.post("/runtime/recover")
def runtime_recover() -> dict[str, Any]:
    try:
        ok, message = service.runtime.recover()
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if ok:
        service.clear_live_alerts_after_recovery()
    return {"ok": ok, "message": message}


@app.post("/vehicle/autonomous/start")
def autonomous_start(request: AutonomousRequest | None = None) -> dict[str, Any]:
    try:
        status = service.runtime.set_autonomous_mode(
            request.target_speed_kmh if request is not None else None,
            replan=True,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": True, "mode": status}


@app.post("/vehicle/autonomous/stop")
def autonomous_stop() -> dict[str, Any]:
    try:
        status = service.runtime.set_manual_mode()
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": True, "mode": status}


@app.post("/vehicle/autonomous/replan")
def autonomous_replan() -> dict[str, Any]:
    try:
        status = service.runtime.set_autonomous_mode(replan=True)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": True, "mode": status}


@app.post("/vehicle/control")
def vehicle_control(request: ControlRequest) -> dict[str, Any]:
    if not service.runtime.running:
        raise HTTPException(status_code=409, detail="SecureEV runtime is not running.")
    if request.throttle > 0 and request.brake > 0:
        raise HTTPException(status_code=422, detail="Throttle and brake cannot be applied together.")
    try:
        published = service.runtime.send_control(request.throttle, request.brake, request.steer)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"ok": published, "control": request.model_dump()}


@app.post("/vehicle/emergency-brake")
def emergency_brake() -> dict[str, Any]:
    if not service.runtime.running:
        raise HTTPException(status_code=409, detail="SecureEV runtime is not running.")
    try:
        published = service.runtime.emergency_brake()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"ok": published}


@app.post("/attacks/launch")
def launch_attack(request: AttackRequest) -> dict[str, Any]:
    try:
        result = service.launch_attack(request.name)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    service.record_attack(result)
    return result


@app.post("/camera/start")
def camera_start(view: str = "rear") -> dict[str, Any]:
    try:
        ok, message = service.runtime.enable_camera(view=view)
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": ok, "view": view, "message": message}


@app.post("/camera/stop")
def camera_stop() -> dict[str, Any]:
    ok, message = service.runtime.disable_camera()
    return {"ok": ok, "message": message}


@app.get("/camera/frame.jpg")
def camera_frame() -> Response:
    if not service.runtime.running:
        raise HTTPException(status_code=409, detail="SecureEV runtime is not running.")
    frame = service.runtime.get_camera_jpeg()
    if not frame:
        raise HTTPException(status_code=503, detail="Camera frame is not available yet.")
    metadata = service.runtime.camera.frame_metadata() if service.runtime.camera is not None else {}
    headers = {"Cache-Control": "no-store"}
    for key, header in (
        ("original_frame_id", "X-Original-Frame-ID"),
        ("original_timestamp", "X-Original-Timestamp"),
        ("processed_frame_id", "X-Processed-Frame-ID"),
        ("processed_timestamp", "X-Processed-Timestamp"),
        ("attack_mode", "X-Camera-Mode"),
    ):
        if metadata.get(key) is not None:
            headers[header] = str(metadata[key])
    return Response(content=frame, media_type="image/jpeg", headers=headers)


@app.get("/camera/mjpeg")
def camera_mjpeg() -> StreamingResponse:
    if not service.runtime.running:
        raise HTTPException(status_code=409, detail="SecureEV runtime is not running.")
    return StreamingResponse(
        service.runtime.camera_mjpeg_stream(),
        media_type="multipart/x-mixed-replace; boundary=frame",
        headers={"Cache-Control": "no-cache", "Pragma": "no-cache"},
    )


@app.get("/reports/summary")
def report_summary() -> dict[str, Any]:
    with SessionLocal() as db:
        counts = {
            "telemetry_records": db.scalar(select(func.count()).select_from(TelemetryRecord)) or 0,
            "security_events": db.scalar(select(func.count()).select_from(SecurityEventRecord)) or 0,
            "attacks": db.scalar(select(func.count()).select_from(AttackRecord)) or 0,
            "responses": db.scalar(select(func.count()).select_from(ResponseRecord)) or 0,
            "recovery_events": db.scalar(select(func.count()).select_from(RecoveryRecord)) or 0,
        }
    return {"generated_at": time.time(), "runtime": service.runtime.get_runtime_status(), "risk": service._risk_status(), "database": counts}


@app.get("/reports/evaluation")
def report_evaluation() -> dict[str, Any]:
    return service.evaluation()


@app.get("/reports/export.json")
def report_export() -> JSONResponse:
    payload = {
        "report": service.evaluation(),
        "summary": {"runtime": service.runtime.get_runtime_status(), "risk": service._risk_status()},
        "attacks": service.attack_history[-200:],
        "responses": service.response_history[-200:],
        "security_events": service.security_events[-200:],
        "recovery": service.recovery_history[-100:],
    }
    return JSONResponse(payload, headers={"Content-Disposition": 'attachment; filename="secureev_report.json"'})


@app.get("/reports/export.csv")
def report_export_csv() -> Response:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["time", "type", "event", "ecu", "severity", "status", "reason"])
    for attack in service.attack_history[-200:]:
        writer.writerow([attack.get("timestamp") or attack.get("recorded_at"), "ATTACK", attack.get("name"), attack.get("target_ecu") or attack.get("ecu"), "", attack.get("status"), attack.get("description", "")])
    for response in service.response_history[-200:]:
        writer.writerow([response.get("timestamp") or response.get("recorded_at"), "RESPONSE", response.get("action"), response.get("ecu"), response.get("severity"), "EXECUTED" if response.get("executed") else "FAILED", response.get("reason", "")])
    for event in service.security_events[-200:]:
        writer.writerow([event.get("timestamp") or event.get("recorded_at"), "SECURITY", event.get("attack_type") or event.get("event_type"), event.get("ecu"), event.get("severity"), event.get("action") or ("DETECTED" if event.get("detected") else "RECORDED"), event.get("reason", "")])
    return Response(content=buffer.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="secureev_report.csv"'})


@app.get("/history/telemetry")
def history_telemetry(
    ecu: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        query = select(TelemetryRecord).order_by(TelemetryRecord.id.desc()).limit(limit)
        if ecu:
            query = query.where(TelemetryRecord.ecu == ecu.strip().upper())
        rows = list(db.scalars(query))
    return [
        {
            "id": row.id,
            "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
            "vehicle_id": row.vehicle_id,
            "ecu": row.ecu,
            "topic": row.topic,
            "message_id": row.message_id,
            "sequence": row.sequence,
            "source_timestamp": row.source_timestamp,
            "data": row.data,
        }
        for row in reversed(rows)
    ]


@app.get("/history/security")
def history_security(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        rows = list(db.scalars(select(SecurityEventRecord).order_by(SecurityEventRecord.id.desc()).limit(limit)))
    return [service._security_row(row) for row in reversed(rows)]


@app.get("/history/attacks")
def history_attacks(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        rows = list(db.scalars(select(AttackRecord).order_by(AttackRecord.id.desc()).limit(limit)))
    return [
        {
            "id": row.id,
            "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
            "name": row.name,
            "target_ecu": row.target_ecu,
            "topic": row.topic,
            "status": row.status,
            "description": row.description,
            "details": row.details,
            **((row.details or {}).copy() if isinstance(row.details, dict) else {}),
        }
        for row in reversed(rows)
    ]


@app.get("/history/responses")
def history_responses(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        rows = list(db.scalars(select(ResponseRecord).order_by(ResponseRecord.id.desc()).limit(limit)))
    return [
        {
            "id": row.id,
            "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
            "action": row.action,
            "ecu": row.ecu,
            "attack_type": row.attack_type,
            "severity": row.severity,
            "executed": row.executed,
            "reason": row.reason,
            "execution_id": row.execution_id,
        }
        for row in reversed(rows)
    ]


@app.get("/history/recovery")
def history_recovery(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        rows = list(db.scalars(select(RecoveryRecord).order_by(RecoveryRecord.id.desc()).limit(limit)))
    return [
        {
            "id": row.id,
            "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
            "vehicle_id": row.vehicle_id,
            "status": row.status,
            "restored_ecus": row.restored_ecus,
            "details": row.details,
        }
        for row in reversed(rows)
    ]


@app.get("/maintenance/records")
def maintenance_records(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    """Read current maintenance rows from the same configured database as attacks."""
    with SessionLocal() as db:
        rows = list(db.scalars(
            select(MaintenanceRecord)
            .order_by(MaintenanceRecord.service_date.desc(), MaintenanceRecord.record_id)
            .limit(limit)
        ))
    return [_maintenance_record_dict(row) for row in rows]


@app.get("/maintenance/records/{record_id}")
def maintenance_record(record_id: str) -> dict[str, Any]:
    with SessionLocal() as db:
        row = db.get(MaintenanceRecord, record_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Maintenance record not found.")
        return _maintenance_record_dict(row)


@app.get("/maintenance/audit")
def maintenance_audit_events(
    record_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        query = select(MaintenanceAuditRecord).order_by(MaintenanceAuditRecord.id.desc()).limit(limit)
        if record_id:
            query = query.where(MaintenanceAuditRecord.record_id == record_id)
        rows = list(db.scalars(query))
    return [
        {
            "id": row.id,
            "record_id": row.record_id,
            "operation": row.operation,
            "timestamp": row.timestamp,
            "before_record": row.before_record,
            "after_record": row.after_record,
        }
        for row in rows
    ]


def _maintenance_record_dict(row: MaintenanceRecord) -> dict[str, Any]:
    return {
        "record_id": row.record_id,
        "vehicle_id": row.vehicle_id,
        "service_date": row.service_date,
        "description": row.description,
        "odometer_km": row.odometer_km,
        "status": row.status,
        "notes": row.notes,
        "recorded_at": row.recorded_at.isoformat() if row.recorded_at else None,
    }


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            await websocket.send_json(service.snapshot())
            await asyncio.sleep(0.20)
    except (WebSocketDisconnect, RuntimeError):
        return
