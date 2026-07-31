"""
Intent Mandate: the signed, task-scoped authority a human grants an agent.

A mandate is NOT a blanket OAuth scope. It carries:
  - who the principal (human) is, and which agent is authorized
  - the task, in plain language (used later by the intent checker)
  - explicit grants: which tools, with which per-tool constraints
  - a spend ceiling for the whole task
  - a human-in-the-loop threshold (single-action amount that forces step-up)
  - an audience allowlist (which targets/domains payments may hit)
  - an expiry

It is signed with the principal's Ed25519 key. The broker verifies the
signature before trusting a single field. Nothing the agent does downstream
can widen this authority.
"""
from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _canonical(obj: Any) -> bytes:
    # Deterministic serialization so signatures verify byte-for-byte.
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class Grant:
    """One tool the agent may call, plus constraints on how it may call it.

    `requires` names params that MUST be present and well-formed for this tool.
    Constraints also imply requirements: a `max_amount` constraint makes
    `amount` mandatory, so renaming the field can't skip the check.
    """
    tool: str
    constraints: dict[str, Any] = field(default_factory=dict)
    requires: list[str] = field(default_factory=list)


@dataclass
class Mandate:
    principal: str                       # the human, e.g. "maya@acme.com"
    agent_id: str                        # the agent instance authorized
    task: str                            # plain-language task description
    grants: list[Grant]
    budget_ceiling: float                # total spend allowed for the task
    currency: str = "USD"
    human_in_loop_amount: float | None = None   # single action >= this -> step up
    audience_allowlist: list[str] = field(default_factory=list)
    audience_allow_glob: bool = False   # wildcards are opt-in; see A11
    ttl_seconds: int = 3600
    mandate_id: str = field(default_factory=lambda: "mnd_" + uuid.uuid4().hex[:12])
    issued_at: float = field(default_factory=lambda: time.time())

    @property
    def expires_at(self) -> float:
        return self.issued_at + self.ttl_seconds

    def is_expired(self, now: float | None = None) -> bool:
        return (now or time.time()) > self.expires_at

    def grant_for(self, tool: str) -> Grant | None:
        for g in self.grants:
            if g.tool == tool:
                return g
        return None

    # ---- serialization / signing -------------------------------------

    def _payload(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    def sign(self, private_key: Ed25519PrivateKey) -> "SignedMandate":
        payload = self._payload()
        sig = private_key.sign(_canonical(payload))
        return SignedMandate(payload=payload, signature=_b64u(sig))


@dataclass
class SignedMandate:
    """A mandate plus its detached Ed25519 signature. This is what's carried
    on the wire and handed to the broker."""
    payload: dict[str, Any]
    signature: str

    def to_json(self) -> str:
        return json.dumps({"payload": self.payload, "signature": self.signature})

    @staticmethod
    def from_json(s: str) -> "SignedMandate":
        d = json.loads(s)
        return SignedMandate(payload=d["payload"], signature=d["signature"])

    def verify(self, public_key: Ed25519PublicKey) -> bool:
        try:
            public_key.verify(_unb64u(self.signature), _canonical(self.payload))
            return True
        except Exception:
            return False

    def mandate(self) -> Mandate:
        p = dict(self.payload)
        grants = [Grant(**g) for g in p.pop("grants")]
        # issued_at is stored; reconstruct without recomputing defaults
        return Mandate(grants=grants, **p)


def new_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key()
