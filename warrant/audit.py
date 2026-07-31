"""
Audit log: an append-only, hash-chained record of every decision.

Each entry commits to the previous entry's hash, so any later tampering breaks
the chain and `verify()` fails. This is the causal trail an incident responder
or auditor needs: for each action, which mandate authorized it, what the
decision was, and why. Maps directly to the EU AI Act logging expectations.

v0.2 security upgrade: the chain is now a *keyed* HMAC-SHA256 chain. With a
plain hash chain, an attacker who can rewrite the log can simply recompute
every subsequent hash and the tampering is invisible. With an HMAC chain they
also need the audit key, which lives with the verifier (e.g. an HSM or a
separate service), not with the log. Pass `key=None` to fall back to the v0.1
unkeyed behavior.

For the MVP this is in-memory + optional JSONL file. In production, back it
with append-only storage (e.g. object-lock bucket or a WORM table).
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any


def _hash(prev_hash: str, body: dict[str, Any], key: bytes | None) -> str:
    payload = (prev_hash + json.dumps(
        body, sort_keys=True, separators=(",", ":"))).encode()
    if key:
        return hmac_mod.new(key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


@dataclass
class AuditEntry:
    seq: int
    ts: float
    mandate_id: str
    tool: str
    params: dict[str, Any]
    decision: str
    reasons: list[str]
    token_jti: str | None
    latency_ms: float
    prev_hash: str
    hash: str = ""


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, path: str | None = None, key: bytes | None = None):
        self._entries: list[AuditEntry] = []
        self._path = path
        self._key = key

    def append(
        self,
        mandate_id: str,
        tool: str,
        params: dict[str, Any],
        decision: str,
        reasons: list[str],
        token_jti: str | None,
        latency_ms: float,
    ) -> AuditEntry:
        prev = self._entries[-1].hash if self._entries else self.GENESIS
        body = {
            "seq": len(self._entries),
            "ts": time.time(),
            "mandate_id": mandate_id,
            "tool": tool,
            "params": params,
            "decision": decision,
            "reasons": reasons,
            "token_jti": token_jti,
            "latency_ms": round(latency_ms, 3),
            "prev_hash": prev,
        }
        entry = AuditEntry(**body, hash=_hash(prev, body, self._key))
        self._entries.append(entry)
        if self._path:
            with open(self._path, "a") as f:
                f.write(json.dumps(asdict(entry)) + "\n")
        return entry

    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def verify(self) -> bool:
        """Recompute the chain; return False if any entry was altered."""
        prev = self.GENESIS
        for e in self._entries:
            body = {
                "seq": e.seq, "ts": e.ts, "mandate_id": e.mandate_id,
                "tool": e.tool, "params": e.params, "decision": e.decision,
                "reasons": e.reasons, "token_jti": e.token_jti,
                "latency_ms": e.latency_ms, "prev_hash": e.prev_hash,
            }
            if e.prev_hash != prev or not hmac_mod.compare_digest(
                    e.hash, _hash(prev, body, self._key)):
                return False
            prev = e.hash
        return True
