"""Maintenance audit contract and its local SQLite adapter.

The protocol is the extension point for a future audit implementation. The
current database adapter stores ordinary rows in SQLite; it is not blockchain,
a distributed ledger, or a hash chain.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Protocol

from database.db import SessionLocal
from database.models import MaintenanceAuditRecord


@dataclass(frozen=True)
class MaintenanceAuditEvent:
    record_id: str
    operation: Literal["modify", "insert", "delete"]
    timestamp: str
    before_record: dict[str, Any] | None
    after_record: dict[str, Any] | None

    @classmethod
    def create(
        cls,
        *,
        record_id: str,
        operation: Literal["modify", "insert", "delete"],
        before_record: dict[str, Any] | None,
        after_record: dict[str, Any] | None,
    ) -> "MaintenanceAuditEvent":
        return cls(
            record_id=record_id,
            operation=operation,
            timestamp=datetime.now(timezone.utc).isoformat(),
            before_record=before_record,
            after_record=after_record,
        )

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class MaintenanceAuditAdapter(Protocol):
    def record_event(self, event: MaintenanceAuditEvent) -> None:
        """Persist or forward one maintenance mutation event."""


class DatabaseMaintenanceAuditAdapter:
    """Persist events to the local maintenance_audit_events SQLite table."""

    def record_event(self, event: MaintenanceAuditEvent) -> None:
        with SessionLocal() as db:
            db.add(
                MaintenanceAuditRecord(
                    record_id=event.record_id,
                    operation=event.operation,
                    timestamp=event.timestamp,
                    before_record=event.before_record,
                    after_record=event.after_record,
                )
            )
            db.commit()
