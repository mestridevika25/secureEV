from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend import main
from blockchain.events import security_event_digest
from database.db import Base
from database.models import BlockchainAnchorRecord, SecurityEventRecord


def test_ids_finding_and_digest_outbox_commit_together(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'security-outbox.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", test_sessions)
    service = main.SecureEVService()
    event = {
        "type": "ids_detection",
        "event_type": "ids_detection",
        "timestamp": 123.0,
        "execution_id": "execution-outbox-test",
        "attack_type": "gps_spoofing",
        "ecu": "TCU",
        "severity": "HIGH",
        "reason": "Reported position differs from ground truth.",
        "evidence": {"receiver_processed": False},
        "mitigation_status": "blocked_by_ips",
    }

    try:
        service.handle_runtime_event(event)

        with test_sessions() as db:
            record = db.scalar(select(SecurityEventRecord))
            anchor = db.scalar(select(BlockchainAnchorRecord))
            assert record is not None
            assert anchor is not None
            assert anchor.status == "pending"
            assert anchor.source_type == "security_event"
            assert anchor.security_event_id == record.id
            assert anchor.event_id == record.details["event_id"]
            assert anchor.event_digest == security_event_digest(record, anchor.event_id)
        assert service.alerts[0]["event_id"] == anchor.event_id
    finally:
        service.attack_manager._pool.shutdown(wait=True)
        engine.dispose()
