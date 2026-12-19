"""Deploy the SecureEV event-anchor contract to the local development chain."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from web3 import Web3


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_PATH = PROJECT_ROOT / "blockchain" / "build" / "SecurityEventAnchor.json"
DEPLOYMENT_PATH = PROJECT_ROOT / "blockchain" / "deployment.local.json"
DEFAULT_RPC_URL = "http://127.0.0.1:8545"


def deploy(rpc_url: str) -> dict[str, Any]:
    if not ARTIFACT_PATH.is_file():
        raise FileNotFoundError(
            "Contract artifact not found. Run `npm run compile` in the blockchain folder first."
        )
    artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
    web3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 5}))
    if not web3.is_connected():
        raise ConnectionError(f"Local blockchain is not reachable at {rpc_url}.")

    accounts = web3.eth.accounts
    if not accounts:
        raise RuntimeError("The configured blockchain has no unlocked deployment account.")
    deployer = Web3.to_checksum_address(os.getenv("SECUREEV_BLOCKCHAIN_ACCOUNT", accounts[0]))
    factory = web3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    transaction_hash = factory.constructor().transact({"from": deployer})
    receipt = web3.eth.wait_for_transaction_receipt(transaction_hash, timeout=30)
    if receipt["status"] != 1 or not receipt["contractAddress"]:
        raise RuntimeError("SecurityEventAnchor deployment transaction failed.")

    deployment = {
        "rpc_url": rpc_url,
        "chain_id": web3.eth.chain_id,
        "contract_address": Web3.to_checksum_address(receipt["contractAddress"]),
        "deployer": deployer,
    }
    DEPLOYMENT_PATH.write_text(
        json.dumps(deployment, indent=2) + "\n",
        encoding="utf-8",
    )
    return deployment


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc-url", default=os.getenv("SECUREEV_BLOCKCHAIN_RPC_URL", DEFAULT_RPC_URL))
    args = parser.parse_args()
    print(json.dumps(deploy(args.rpc_url), indent=2))


if __name__ == "__main__":
    main()
