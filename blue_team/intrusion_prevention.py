"""Runtime mode and decisions for SecureEV's inline prevention controls."""

from __future__ import annotations

from threading import RLock
from typing import Any


class IntrusionPreventionSystem:
    """Control enforcement for the isolated SecureEV simulation."""

    MODES = {"monitor", "enforce"}

    def __init__(self, mode: str = "monitor") -> None:
        self._lock = RLock()
        self._mode = "monitor"
        self.set_mode(mode)

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    def set_mode(self, mode: str) -> str:
        normalized = str(mode).strip().lower()
        if normalized not in self.MODES:
            raise ValueError("Protection mode must be 'monitor' or 'enforce'.")
        with self._lock:
            self._mode = normalized
        return normalized

    def inspect_attack_attempt(self, attack_id: str) -> dict[str, Any] | None:
        """Block controlled dashboard scenarios before their attack code runs."""
        if not self.enforcing:
            return None
        return {
            "action": "BLOCK",
            "rule": "deny_controlled_attack_scenarios",
            "attack_id": attack_id,
            "reason": "IPS enforce mode blocks controlled Red Team scenarios before execution.",
        }
