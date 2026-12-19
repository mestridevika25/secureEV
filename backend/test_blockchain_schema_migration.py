from datetime import datetime, timezone

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from backend import main
from database import db as database
from database.models import BlockchainAnchorRecord, ResponseRecord, SecurityEventRecord


def test_legacy_blockchain_anchor_table_migrates_and_lists_records(
    tmp_path,
    monkeypatch,
):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy-anchors.db'}")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE blockchain_anchors ("
            "id INTEGER NOT NULL PRIMARY KEY, "
            "event_id VARCHAR(64) NOT NULL, "
            "security_event_id INTEGER NOT NULL, "
            "event_digest VARCHAR(64) NOT NULL, "
            "status VARCHAR(24) NOT NULL, "
            "attempts INTEGER NOT NULL, "
            "transaction_hash VARCHAR(66), "
            "block_number INTEGER, "
            "last_error TEXT, "
            "created_at DATETIME NOT NULL, "
            "anchored_at DATETIME, "
            "next_attempt_at DATETIME NOT NULL)"
        ))
        connection.execute(text(
            "INSERT INTO blockchain_anchors "
            "(id, event_id, security_event_id, event_digest, status, attempts, "
            "created_at, next_attempt_at) "
            "VALUES (1, 'legacy-security-event', 1, :digest, 'pending', 0, "
            "'2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        ), {"digest": "a" * 64})

    monkeypatch.setattr(database, "engine", engine)
    database.init_db()

    anchor_columns = {
        column["name"]: column
        for column in inspect(engine).get_columns("blockchain_anchors")
    }
    assert {"source_type", "response_id"}.issubset(anchor_columns)
    assert anchor_columns["security_event_id"]["nullable"] is True

    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", sessions)
    with sessions() as db:
        db.add(SecurityEventRecord(
            id=1,
            event_type="ids_detection",
            severity="HIGH",
            details={"execution_id": "execution-legacy"},
        ))
        response = ResponseRecord(
            action="block_attack",
            ecu="VCU",
            attack_type="controlled_attack_attempt",
            severity="HIGH",
            executed=True,
            reason="Blocked by IPS.",
            execution_id="execution-response",
        )
        db.add(response)
        db.flush()
        db.add(BlockchainAnchorRecord(
            event_id="response-event",
            source_type="response",
            response_id=response.id,
            event_digest="b" * 64,
            status="pending",
            attempts=0,
            next_attempt_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        ))
        db.commit()

    anchors = main.blockchain_anchors(limit=10)
    assert {anchor["event_id"] for anchor in anchors} == {
        "legacy-security-event",
        "response-event",
    }
    assert next(
        anchor for anchor in anchors if anchor["event_id"] == "legacy-security-event"
    )["event_type"] == "ids_detection"
    assert next(
        anchor for anchor in anchors if anchor["event_id"] == "response-event"
    )["event_type"] == "response_action"

    engine.dispose()
