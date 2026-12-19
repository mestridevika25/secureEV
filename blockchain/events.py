"""Canonical security-event serialization used for blockchain anchoring."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def audit_event_envelope(
    record: Any,
    event_id: str,
    source_type: str,
) -> dict[str, Any]:
    recorded_at = record.recorded_at
    if not isinstance(recorded_at, datetime):
        raise TypeError("Audit record recorded_at must be a datetime.")
    if recorded_at.tzinfo is None:
        recorded_at = recorded_at.replace(tzinfo=timezone.utc)
    else:
        recorded_at = recorded_at.astimezone(timezone.utc)
    if source_type == "security_event":
        details = record.details
        if not isinstance(details, dict):
            raise TypeError("Security event details must be a JSON object.")
        return {
            "schema_version": 1,
            "source_type": source_type,
            "event_id": event_id,
            "record_id": record.id,
            "recorded_at": recorded_at.isoformat(timespec="microseconds"),
            "event_type": record.event_type,
            "severity": record.severity,
            "ecu": record.ecu,
            "attack_type": record.attack_type,
            "action": record.action,
            "reason": record.reason,
            "details": details,
        }
    if source_type == "response":
        return {
            "schema_version": 1,
            "source_type": source_type,
            "event_id": event_id,
            "record_id": record.id,
            "recorded_at": recorded_at.isoformat(timespec="microseconds"),
            "event_type": "response_action",
            "action": record.action,
            "ecu": record.ecu,
            "attack_type": record.attack_type,
            "severity": record.severity,
            "executed": bool(record.executed),
            "reason": record.reason,
            "execution_id": record.execution_id,
        }
    raise ValueError(f"Unsupported blockchain audit record type: {source_type}")


def canonical_event_bytes(record: Any, event_id: str, source_type: str) -> bytes:
    envelope = audit_event_envelope(record, event_id, source_type)
    serialized = json.dumps(
        envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return serialized.encode("utf-8")


def audit_record_digest(record: Any, event_id: str, source_type: str) -> str:
    return hashlib.sha256(
        canonical_event_bytes(record, event_id, source_type)
    ).hexdigest()


def security_event_digest(record: Any, event_id: str) -> str:
    return audit_record_digest(record, event_id, "security_event")
