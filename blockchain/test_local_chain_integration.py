"""Opt-in test against a running local Anvil node and deployed contract."""

from __future__ import annotations

import json
import os
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from web3 import Web3
from web3.exceptions import ContractLogicError

from backend import main
from blockchain.worker import ARTIFACT_PATH, BlockchainAnchorWorker, BlockchainConfig
from database.db import Base
from database.models import BlockchainAnchorRecord, SecurityEventRecord


pytestmark = pytest.mark.skipif(
    os.getenv("SECUREEV_RUN_LOCAL_CHAIN_TEST") != "1",
    reason="Set SECUREEV_RUN_LOCAL_CHAIN_TEST=1 to run against a deployed local contract.",
)


def test_ips_event_is_anchored_and_database_tampering_is_detected(tmp_path, monkeypatch):
    rpc_url = os.getenv("SECUREEV_BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
    contract_address = os.getenv("SECUREEV_BLOCKCHAIN_CONTRACT_ADDRESS")
    if not contract_address:
        pytest.fail("Set SECUREEV_BLOCKCHAIN_CONTRACT_ADDRESS to the deployed local contract.")

    engine = create_engine(f"sqlite:///{tmp_path / 'local-chain-test.db'}")
    Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", test_sessions)
    service = main.SecureEVService()
    service.attack_manager.set_protection_mode(service.runtime, "enforce")
    service.runtime.running = True
    monkeypatch.setattr(main, "service", service)
    execution = main.start_attack_execution(
        "geolocation_spoofing",
        main.AttackExecutionRequest(parameters={}),
    )
    assert execution["status"] == "blocked"
    with test_sessions() as db:
        anchors = db.query(BlockchainAnchorRecord).all()
        security_anchor = next(
            row for row in anchors if row.source_type == "security_event"
        )
        response_anchor = next(
            row for row in anchors if row.source_type == "response"
        )
        event_id = security_anchor.event_id
        response_event_id = response_anchor.event_id

    web3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 3}))
    if not web3.is_connected():
        pytest.fail(f"Local blockchain is unreachable at {rpc_url}.")
    config = BlockchainConfig(
        rpc_url=rpc_url,
        contract_address=contract_address,
        sender=os.getenv("SECUREEV_BLOCKCHAIN_ACCOUNT") or web3.eth.accounts[0],
        poll_interval=0.1,
        chain_id=web3.eth.chain_id,
    )
    worker = BlockchainAnchorWorker(config=config, session_factory=test_sessions)
    service.blockchain_worker = worker
    monkeypatch.setattr(main, "service", service)

    try:
        worker.start()
        deadline = time.monotonic() + 10
        while worker.status()["counts"]["anchored"] < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        worker.stop()
        assert worker.status()["counts"]["anchored"] == 2
        initial_block_number = web3.eth.block_number
        with test_sessions() as db:
            anchor = db.query(BlockchainAnchorRecord).filter_by(
                event_id=event_id
            ).one()
            original_transaction_hash = anchor.transaction_hash
            assert original_transaction_hash is not None
            for entry in db.query(BlockchainAnchorRecord).all():
                entry.status = "pending"
            db.commit()
        assert worker.poll_once() == 2
        assert web3.eth.block_number == initial_block_number
        with test_sessions() as db:
            anchor = db.query(BlockchainAnchorRecord).filter_by(
                event_id=event_id
            ).one()
            assert anchor.transaction_hash == original_transaction_hash
        assert main.blockchain_status()["counts"]["anchored"] == 2
        listed_anchors = main.blockchain_anchors(limit=10)
        assert {anchor["event_id"] for anchor in listed_anchors} == {
            event_id,
            response_event_id,
        }
        assert any(anchor["event_type"] == "response_action" for anchor in listed_anchors)
        verification = main.verify_blockchain_anchor(event_id)
        assert verification["verified"] is True
        assert verification["status"] == "verified"
        assert main.verify_blockchain_anchor(response_event_id)["verified"] is True

        artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
        contract = web3.eth.contract(
            address=contract_address,
            abi=artifact["abi"],
        )
        with test_sessions() as db:
            anchor = db.query(BlockchainAnchorRecord).filter_by(
                event_id=event_id
            ).one()
            anchored_digest = bytes.fromhex(anchor.event_digest)
        event_key = Web3.keccak(text=event_id)
        contract.functions.anchor(
            event_key,
            anchored_digest,
        ).call({"from": config.sender})
        assert contract.functions.anchoredDigests(event_key).call() == anchored_digest
        with pytest.raises(ContractLogicError):
            contract.functions.anchor(
                event_key,
                Web3.keccak(text="conflicting-digest"),
            ).call({"from": config.sender})
        with pytest.raises(ContractLogicError):
            contract.functions.anchor(
                event_key,
                anchored_digest,
            ).call({"from": web3.eth.accounts[1]})
        with pytest.raises(ContractLogicError):
            contract.functions.anchor(
                bytes(32),
                anchored_digest,
            ).call({"from": config.sender})
        with pytest.raises(ContractLogicError):
            contract.functions.anchor(
                Web3.keccak(text="empty-digest"),
                bytes(32),
            ).call({"from": config.sender})

        with test_sessions() as db:
            record = db.query(SecurityEventRecord).one()
            record.reason = "Edited after the ledger anchor."
            db.commit()

        tamper_check = main.verify_blockchain_anchor(event_id)
        assert tamper_check["verified"] is False
        assert tamper_check["status"] == "database_mismatch"
        assert tamper_check["ledger_matches_anchor"] is True

        replacement_factory = web3.eth.contract(
            abi=artifact["abi"],
            bytecode=artifact["bytecode"],
        )
        deployment_tx = replacement_factory.constructor().transact(
            {"from": config.sender}
        )
        replacement_receipt = web3.eth.wait_for_transaction_receipt(
            deployment_tx,
            timeout=30,
        )
        replacement_config = BlockchainConfig(
            rpc_url=rpc_url,
            contract_address=replacement_receipt["contractAddress"],
            sender=config.sender,
            poll_interval=0.1,
            chain_id=config.chain_id,
        )
        replacement_worker = BlockchainAnchorWorker(
            config=replacement_config,
            session_factory=test_sessions,
        )
        service.blockchain_worker = replacement_worker
        assert replacement_worker.reconcile_anchored() == 2
        replacement_status = main.blockchain_status()
        assert replacement_status["counts"]["integrity_error"] == 1
        assert replacement_status["counts"]["ledger_mismatch"] == 1
        assert main.verify_blockchain_anchor(response_event_id)["status"] == "not_anchored"
    finally:
        worker.stop()
        service.attack_manager._pool.shutdown(wait=True)
        engine.dispose()
