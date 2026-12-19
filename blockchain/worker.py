"""Asynchronous outbox worker for anchoring and verifying SecureEV events."""

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from web3 import Web3

from blockchain.events import audit_record_digest
from database.db import SessionLocal
from database.models import BlockchainAnchorRecord, ResponseRecord, SecurityEventRecord


LOGGER = logging.getLogger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RPC_URL = "http://127.0.0.1:8545"
ARTIFACT_PATH = PROJECT_ROOT / "blockchain" / "build" / "SecurityEventAnchor.json"
DEPLOYMENT_PATH = PROJECT_ROOT / "blockchain" / "deployment.local.json"
RETRYABLE_STATUSES = {"pending", "failed"}


@dataclass(frozen=True)
class BlockchainConfig:
    rpc_url: str
    contract_address: str | None
    sender: str | None
    poll_interval: float
    chain_id: int | None = None

    @classmethod
    def from_environment(cls) -> BlockchainConfig:
        deployment: dict[str, Any] = {}
        if DEPLOYMENT_PATH.is_file():
            deployment = json.loads(DEPLOYMENT_PATH.read_text(encoding="utf-8"))
            if not isinstance(deployment, dict):
                raise ValueError("Blockchain deployment configuration must be a JSON object.")

        poll_interval = float(os.getenv("SECUREEV_BLOCKCHAIN_POLL_SECONDS", "1.0"))
        if poll_interval < 0.1:
            raise ValueError("SECUREEV_BLOCKCHAIN_POLL_SECONDS must be at least 0.1.")
        expected_chain_id = os.getenv("SECUREEV_BLOCKCHAIN_CHAIN_ID")
        if expected_chain_id is None:
            expected_chain_id = deployment.get("chain_id")

        return cls(
            rpc_url=os.getenv(
                "SECUREEV_BLOCKCHAIN_RPC_URL",
                str(deployment.get("rpc_url") or DEFAULT_RPC_URL),
            ),
            contract_address=(
                os.getenv("SECUREEV_BLOCKCHAIN_CONTRACT_ADDRESS")
                or deployment.get("contract_address")
            ),
            sender=os.getenv("SECUREEV_BLOCKCHAIN_ACCOUNT") or deployment.get("deployer"),
            poll_interval=poll_interval,
            chain_id=int(expected_chain_id) if expected_chain_id is not None else None,
        )


class EventIntegrityError(RuntimeError):
    """Raised when persisted event data no longer matches its initial digest."""


class BlockchainAnchorWorker:
    def __init__(
        self,
        config: BlockchainConfig | None = None,
        session_factory: Callable[[], Session] = SessionLocal,
        artifact_path: Path = ARTIFACT_PATH,
    ) -> None:
        self.config = config or BlockchainConfig.from_environment()
        self.session_factory = session_factory
        self.artifact_path = artifact_path
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._health_lock = threading.Lock()
        self._connected = False
        self._chain_id: int | None = None
        self._last_error: str | None = None

    def start(self) -> None:
        if not self.config.contract_address:
            LOGGER.info("Blockchain anchoring is not configured; security events remain queued.")
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="secureev-blockchain-anchor",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def status(self) -> dict[str, Any]:
        with self.session_factory() as db:
            counts = dict(
                db.execute(
                    select(BlockchainAnchorRecord.status, func.count())
                    .group_by(BlockchainAnchorRecord.status)
                ).all()
            )
        with self._health_lock:
            connected = self._connected
            chain_id = self._chain_id
            last_error = self._last_error
        return {
            "configured": bool(self.config.contract_address),
            "connected": connected,
            "worker_running": bool(self._thread and self._thread.is_alive()),
            "rpc_url": self.config.rpc_url,
            "contract_address": self.config.contract_address,
            "expected_chain_id": self.config.chain_id,
            "chain_id": chain_id,
            "counts": {
                "pending": counts.get("pending", 0),
                "anchored": counts.get("anchored", 0),
                "failed": counts.get("failed", 0),
                "integrity_error": counts.get("integrity_error", 0),
                "ledger_mismatch": counts.get("ledger_mismatch", 0),
            },
            "last_error": last_error,
        }

    def reconcile_anchored(self) -> int:
        web3, contract, _ = self._connect()
        with self.session_factory() as db:
            entry_ids = list(
                db.scalars(
                    select(BlockchainAnchorRecord.id)
                    .where(BlockchainAnchorRecord.status == "anchored")
                    .order_by(BlockchainAnchorRecord.id)
                )
            )

        checked = 0
        for entry_id in entry_ids:
            record_missing = False
            with self.session_factory() as db:
                entry = db.get(BlockchainAnchorRecord, entry_id)
                if entry is None:
                    continue
                record = self._source_record(db, entry)
                if record is None:
                    record_missing = True
                else:
                    current_digest = audit_record_digest(
                        record,
                        entry.event_id,
                        entry.source_type,
                    )
                expected_digest = entry.event_digest
                event_id = entry.event_id

            if record_missing:
                self._mark_integrity_error(
                    entry_id,
                    f"Audit record for anchor {event_id} is missing.",
                )
            elif current_digest != expected_digest:
                self._mark_integrity_error(
                    entry_id,
                    f"Audit record for event {event_id} differs from its stored digest.",
                )
            else:
                ledger_digest = contract.functions.anchoredDigests(
                    Web3.keccak(text=event_id)
                ).call()
                if bytes(ledger_digest).hex() != expected_digest:
                    self._mark_ledger_mismatch(
                        entry_id,
                        f"Ledger no longer contains the anchored digest for event {event_id}.",
                    )
            checked += 1
        self._set_health(True, web3.eth.chain_id, None)
        return checked

    def poll_once(self) -> int:
        web3, contract, sender = self._connect()
        with self.session_factory() as db:
            now = datetime.now(timezone.utc)
            entry_ids = list(
                db.scalars(
                    select(BlockchainAnchorRecord.id)
                    .where(
                        BlockchainAnchorRecord.status.in_(RETRYABLE_STATUSES),
                        BlockchainAnchorRecord.next_attempt_at <= now,
                    )
                    .order_by(BlockchainAnchorRecord.id)
                    .limit(25)
                )
            )

        anchored = 0
        for entry_id in entry_ids:
            try:
                if self._anchor_entry(web3, contract, sender, entry_id):
                    anchored += 1
            except EventIntegrityError as exc:
                self._mark_integrity_error(entry_id, str(exc))
                LOGGER.error("Refusing to anchor modified SecureEV event: %s", exc)
            except Exception as exc:
                self._mark_failed(entry_id, exc)
                LOGGER.exception("Could not anchor SecureEV security event outbox row %s.", entry_id)
        self._set_health(True, web3.eth.chain_id, None)
        return anchored

    def verify(self, event_id: str) -> dict[str, Any]:
        with self.session_factory() as db:
            anchor = db.scalar(
                select(BlockchainAnchorRecord).where(
                    BlockchainAnchorRecord.event_id == event_id
                )
            )
            if anchor is None:
                raise LookupError(f"Blockchain anchor not found for event {event_id}.")
            record = (
                db.get(SecurityEventRecord, anchor.security_event_id)
                if anchor.source_type == "security_event"
                else db.get(ResponseRecord, anchor.response_id)
                if anchor.source_type == "response"
                else None
            )
            if record is None:
                raise LookupError(f"Audit record for event {event_id} no longer exists.")
            expected_digest = anchor.event_digest
            current_digest = audit_record_digest(
                record,
                anchor.event_id,
                anchor.source_type,
            )
            event_type = (
                record.event_type
                if anchor.source_type == "security_event"
                else "response_action"
            )

        database_matches = current_digest == expected_digest
        result: dict[str, Any] = {
            "event_id": event_id,
            "event_type": event_type,
            "status": "not_configured",
            "database_matches_anchor": database_matches,
            "ledger_matches_anchor": None,
            "verified": False,
            "expected_digest": expected_digest,
            "current_digest": current_digest,
        }
        if not self.config.contract_address:
            result["status"] = "not_configured"
            return result

        try:
            _, contract, _ = self._connect()
            on_chain_digest = contract.functions.anchoredDigests(
                Web3.keccak(text=event_id)
            ).call()
        except Exception as exc:
            LOGGER.warning("Blockchain verification unavailable for event %s: %s", event_id, exc)
            result["status"] = "ledger_unavailable"
            result["error"] = str(exc)
            return result

        ledger_matches = bytes(on_chain_digest).hex() == expected_digest
        is_unanchored = bytes(on_chain_digest) == bytes(32)
        result["ledger_matches_anchor"] = ledger_matches
        result["verified"] = database_matches and ledger_matches
        result["status"] = (
            "database_mismatch" if not database_matches
            else "not_anchored" if is_unanchored
            else "verified" if ledger_matches
            else "ledger_mismatch"
        )
        return result

    def _run(self) -> None:
        reconciled = False
        while not self._stop_event.is_set():
            try:
                if not reconciled:
                    self.reconcile_anchored()
                    reconciled = True
                self.poll_once()
            except Exception as exc:
                self._set_health(False, None, str(exc))
                LOGGER.exception("Blockchain anchor worker could not reach its ledger.")
            self._stop_event.wait(self.config.poll_interval)

    def _connect(self) -> tuple[Web3, Any, str]:
        if not self.config.contract_address:
            raise RuntimeError("Blockchain contract address is not configured.")
        if not self.artifact_path.is_file():
            raise FileNotFoundError(
                f"Contract ABI artifact is missing: {self.artifact_path}. Run npm run compile."
            )

        artifact = json.loads(self.artifact_path.read_text(encoding="utf-8"))
        web3 = Web3(
            Web3.HTTPProvider(
                self.config.rpc_url,
                request_kwargs={"timeout": 3},
            )
        )
        if not web3.is_connected():
            self._set_health(False, None, f"RPC is unreachable at {self.config.rpc_url}.")
            raise ConnectionError(f"RPC is unreachable at {self.config.rpc_url}.")
        chain_id = web3.eth.chain_id
        if self.config.chain_id is not None and chain_id != self.config.chain_id:
            message = (
                f"Connected chain ID {chain_id} does not match configured "
                f"chain ID {self.config.chain_id}."
            )
            self._set_health(False, chain_id, message)
            raise RuntimeError(message)

        address = Web3.to_checksum_address(self.config.contract_address)
        if not web3.eth.get_code(address):
            raise RuntimeError(f"No deployed contract code found at {address}.")
        contract = web3.eth.contract(address=address, abi=artifact["abi"])
        accounts = web3.eth.accounts
        configured_sender = self.config.sender or (accounts[0] if accounts else None)
        if not configured_sender:
            raise RuntimeError("The configured blockchain has no unlocked transaction account.")
        sender = Web3.to_checksum_address(configured_sender)
        self._set_health(True, chain_id, None)
        return web3, contract, sender

    def _anchor_entry(
        self,
        web3: Web3,
        contract: Any,
        sender: str,
        entry_id: int,
    ) -> bool:
        with self.session_factory() as db:
            entry = db.get(BlockchainAnchorRecord, entry_id)
            if entry is None:
                return False
            record = self._source_record(db, entry)
            if record is None:
                raise EventIntegrityError(
                    f"Audit record for anchor {entry.event_id} is missing."
                )
            current_digest = audit_record_digest(
                record,
                entry.event_id,
                entry.source_type,
            )
            expected_digest = entry.event_digest
            event_id = entry.event_id
            existing_transaction_hash = entry.transaction_hash
            existing_block_number = entry.block_number
            if current_digest != expected_digest:
                raise EventIntegrityError(
                    f"Security event {event_id} differs from its stored outbox digest."
                )

        event_key = Web3.keccak(text=event_id)
        digest_bytes = bytes.fromhex(expected_digest)
        stored_digest = contract.functions.anchoredDigests(event_key).call()
        if bytes(stored_digest) != bytes(32):
            if bytes(stored_digest) != digest_bytes:
                raise EventIntegrityError(
                    f"Ledger already has a different digest for event {event_id}."
                )
            self._mark_anchored(
                entry_id,
                existing_transaction_hash,
                existing_block_number,
            )
            return True

        transaction_hash = contract.functions.anchor(
            event_key,
            digest_bytes,
        ).transact({"from": sender})
        receipt = web3.eth.wait_for_transaction_receipt(transaction_hash, timeout=30)
        if receipt["status"] != 1:
            raise RuntimeError(f"Anchor transaction failed for event {event_id}.")
        self._mark_anchored(
            entry_id,
            Web3.to_hex(transaction_hash),
            int(receipt["blockNumber"]),
        )
        return True

    @staticmethod
    def _source_record(
        db: Session,
        entry: BlockchainAnchorRecord,
    ) -> SecurityEventRecord | ResponseRecord | None:
        if entry.source_type == "security_event":
            return db.get(SecurityEventRecord, entry.security_event_id)
        if entry.source_type == "response":
            return db.get(ResponseRecord, entry.response_id)
        raise ValueError(f"Unsupported blockchain audit record type: {entry.source_type}")

    def _mark_anchored(
        self,
        entry_id: int,
        transaction_hash: str | None,
        block_number: int | None,
    ) -> None:
        with self.session_factory() as db:
            entry = db.get(BlockchainAnchorRecord, entry_id)
            if entry is None:
                return
            entry.status = "anchored"
            entry.transaction_hash = transaction_hash
            entry.block_number = block_number
            entry.anchored_at = datetime.now(timezone.utc)
            entry.last_error = None
            db.commit()

    def _mark_integrity_error(self, entry_id: int, error: str) -> None:
        with self.session_factory() as db:
            entry = db.get(BlockchainAnchorRecord, entry_id)
            if entry is None:
                return
            entry.status = "integrity_error"
            entry.last_error = error[:1000]
            db.commit()

    def _mark_ledger_mismatch(self, entry_id: int, error: str) -> None:
        with self.session_factory() as db:
            entry = db.get(BlockchainAnchorRecord, entry_id)
            if entry is None:
                return
            entry.status = "ledger_mismatch"
            entry.last_error = error[:1000]
            db.commit()

    def _mark_failed(self, entry_id: int, error: Exception) -> None:
        with self.session_factory() as db:
            entry = db.get(BlockchainAnchorRecord, entry_id)
            if entry is None:
                return
            entry.attempts += 1
            entry.status = "failed"
            entry.last_error = str(error)[:1000]
            delay_seconds = min(300, 2 ** min(entry.attempts, 8))
            entry.next_attempt_at = datetime.now(timezone.utc) + timedelta(seconds=delay_seconds)
            db.commit()

    def _set_health(
        self,
        connected: bool,
        chain_id: int | None,
        error: str | None,
    ) -> None:
        with self._health_lock:
            self._connected = connected
            self._chain_id = chain_id
            self._last_error = error
