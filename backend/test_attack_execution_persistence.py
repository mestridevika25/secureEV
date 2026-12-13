from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import main
from database.db import Base
from database.models import AttackRecord


def test_attack_execution_history_survives_service_restart(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'restart.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", test_sessions)

    completed = {
        "execution_id": "execution-completed",
        "attack_id": "cloud_update",
        "status": "completed",
        "parameters": {"version": "9.1.0"},
        "result": {"status": "completed", "details": {"evidence": "received"}},
        "error": None,
        "started_at": 100.0,
        "finished_at": 101.5,
    }
    failed = {
        "execution_id": "execution-failed",
        "attack_id": "ecu_update_threat",
        "status": "failed",
        "parameters": {"ecu": "VCU"},
        "result": None,
        "error": "verification failed",
        "started_at": 200.0,
        "finished_at": 201.0,
    }
    with test_sessions() as db:
        db.add_all([
            AttackRecord(name="cloud_update", status="completed", details=completed),
            AttackRecord(name="ecu_update_threat", status="failed", details=failed),
            AttackRecord(
                name="unlock_lock", status="running",
                details={"execution_id": "execution-interrupted", "attack_id": "unlock_lock", "status": "running"},
            ),
        ])
        db.commit()

    # A new service and manager model a FastAPI process restart.
    restarted = main.SecureEVService()
    restarted.hydrate_from_db()
    monkeypatch.setattr(main, "service", restarted)

    history = main.attack_execution_history(limit=50)
    assert [row["execution_id"] for row in history] == ["execution-failed", "execution-completed"]
    assert history[0]["status"] == "failed"
    assert history[0]["attack_id"] == failed["attack_id"]
    assert history[0]["parameters"] == failed["parameters"]
    assert history[0]["error"] == failed["error"]
    assert history[0]["started_at"] == failed["started_at"]
    assert history[0]["finished_at"] == failed["finished_at"]
    assert history[1]["parameters"] == completed["parameters"]
    assert history[1]["result"] == completed["result"]
    assert history[1]["started_at"] == completed["started_at"]
    assert history[1]["finished_at"] == completed["finished_at"]
    assert main.attack_execution_status("execution-completed")["result"] == completed["result"]
    assert main.attack_execution_status("execution-failed")["error"] == failed["error"]
    assert restarted.attack_manager.status("execution-interrupted") is None

    restarted.attack_manager._pool.shutdown(wait=True)
    engine.dispose()
