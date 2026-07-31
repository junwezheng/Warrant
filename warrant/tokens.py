"""
Capability tokens: the short-lived, single-use, audience-bound proof the broker
mints when (and only when) it approves a specific action.

Unlike the mandate (which authorizes a *task*), a capability token authorizes
*one action*: this tool, these exact params, this target, valid for a few
seconds, usable once. A downstream tool/resource server should verify the
token's signature and audience before acting. This is what makes a stolen
mandate or a hijacked agent unable to replay authority.
"""
from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass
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
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class SpentTokenError(Exception):
    pass


@dataclass
class CapabilityToken:
    claims: dict[str, Any]
    signature: str

    @property
    def jti(self) -> str:
        return self.claims["jti"]

    def to_json(self) -> str:
        return json.dumps({"claims": self.claims, "signature": self.signature})

    def verify(self, public_key: Ed25519PublicKey, now: float | None = None) -> bool:
        try:
            public_key.verify(_unb64u(self.signature), _canonical(self.claims))
        except Exception:
            return False
        return (now or time.time()) <= self.claims["exp"]


class TokenIssuer:
    """Signs capability tokens and tracks single-use redemption (jti replay
    protection). In production the jti store is Redis/DB with TTL; here it's
    an in-memory set, which is enough for the MVP and beta harness."""

    def __init__(self, signing_key: Ed25519PrivateKey, default_ttl: int = 30):
        self._sk = signing_key
        self._default_ttl = default_ttl
        self._redeemed: set[str] = set()

    def issue(
        self,
        mandate_id: str,
        tool: str,
        params: dict[str, Any],
        audience: str,
        ttl: int | None = None,
        actor: str | None = None,
    ) -> CapabilityToken:
        now = time.time()
        claims = {
            "jti": "cap_" + uuid.uuid4().hex[:16],
            "mandate_id": mandate_id,
            "tool": tool,
            "params": params,          # binds the token to THESE exact params
            "aud": audience,
            "act": actor,              # v0.2: bound to the agent instance;
                                       # downstream verifies actor == presenter
            "iat": now,
            "exp": now + (ttl or self._default_ttl),
        }
        sig = _b64u(self._sk.sign(_canonical(claims)))
        return CapabilityToken(claims=claims, signature=sig)

    def redeem(self, token: CapabilityToken) -> None:
        """Mark a token as used. Raises if already spent."""
        if token.jti in self._redeemed:
            raise SpentTokenError(f"token {token.jti} already redeemed")
        self._redeemed.add(token.jti)
