"""
The Warrant broker (Policy Enforcement Point) — v0.2.

Every tool call goes through `authorize()`. v0.2 adds:

Efficiency
  - Mandate signature verification is cached: Ed25519 verify (~0.1-0.2ms)
    runs once per unique signed mandate, not once per call.

Security
  - Revocation: `revoke(mandate_id)` kills a mandate instantly (the missing
    "unplug it" control 95% of enterprises say they lack).
  - Circuit breaker: repeated DENYs (deny-probing) or velocity anomalies
    auto-suspend the mandate — a hijacked agent gets contained, not throttled.
  - Capability tokens are bound to the mandate's agent_id, so a token stolen
    by a different agent instance fails audience/actor checks downstream.

Intelligence
  - ContentRiskScanner (DLP-lite) runs on every call: secrets/PII leaving in
    egress payloads deny even when the destination is allowlisted.
  - AnomalyDetector feeds the circuit breaker.
  - Optional LLM intent judge (see policy/intel) sits behind all of it.
  - Shadow mode: evaluate + log everything, enforce nothing — the tool for
    measuring false positives on real traffic before you turn enforcement on.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .audit import AuditLog, AuditEntry
from .intel import AnomalyDetector, ContentRiskScanner
from .mandate import SignedMandate
from .policy import Decision, PolicyEngine, PolicyResult, TaskState, ToolCall
from .tokens import CapabilityToken, TokenIssuer


@dataclass
class BrokerDecision:
    decision: Decision
    reasons: list[str]
    token: CapabilityToken | None
    audit: AuditEntry
    enforced: bool = True          # False in shadow mode
    would_deny: bool = False       # shadow mode: what enforcement would have done

    @property
    def allowed(self) -> bool:
        return self.decision == Decision.ALLOW


class MandateVerificationError(Exception):
    pass


class MandateRevokedError(Exception):
    pass


class Broker:
    def __init__(
        self,
        principal_public_key: Ed25519PublicKey,
        issuer_signing_key: Ed25519PrivateKey,
        policy: PolicyEngine | None = None,
        audit_path: str | None = None,
        audit_key: bytes | None = None,
        token_ttl: int = 30,
        shadow_mode: bool = False,
        scanner: ContentRiskScanner | None = None,
        anomaly: AnomalyDetector | None = None,
        circuit_breaker: bool = True,
    ):
        self._principal_pk = principal_public_key
        self._policy = policy or PolicyEngine()
        self._issuer = TokenIssuer(issuer_signing_key, default_ttl=token_ttl)
        self._audit = AuditLog(path=audit_path, key=audit_key)
        self._state: dict[str, TaskState] = {}
        self._verified_sigs: set[str] = set()      # efficiency: verify-once cache
        self._revoked: set[str] = set()            # security: revocation registry
        self._suspended: dict[str, str] = {}       # mandate_id -> reason
        self.shadow_mode = shadow_mode
        self._scanner = scanner or ContentRiskScanner()
        self._anomaly = anomaly or AnomalyDetector()
        self._circuit_breaker = circuit_breaker

    # ---- admin controls -------------------------------------------------

    @property
    def audit_log(self) -> AuditLog:
        return self._audit

    def revoke(self, mandate_id: str) -> None:
        """Instant kill switch for a mandate."""
        self._revoked.add(mandate_id)

    def suspended_reason(self, mandate_id: str) -> str | None:
        return self._suspended.get(mandate_id)

    def reinstate(self, mandate_id: str) -> None:
        """Human clears a circuit-breaker suspension after review."""
        self._suspended.pop(mandate_id, None)

    # ---- core -----------------------------------------------------------

    def _state_for(self, mandate_id: str) -> TaskState:
        return self._state.setdefault(mandate_id, TaskState())

    def _verify_cached(self, signed: SignedMandate) -> None:
        if signed.signature in self._verified_sigs:
            return
        if not signed.verify(self._principal_pk):
            raise MandateVerificationError("mandate signature invalid")
        self._verified_sigs.add(signed.signature)

    def authorize(
        self,
        signed: SignedMandate,
        call: ToolCall,
        human_approval: bool = False,
    ) -> BrokerDecision:
        t0 = time.perf_counter()

        # 1. signature (cached after first verify of this exact mandate)
        self._verify_cached(signed)
        mandate = signed.mandate()
        mid = mandate.mandate_id

        # 2. revocation & circuit-breaker suspension — checked before policy
        if mid in self._revoked:
            return self._finish(mandate, call, PolicyResult(
                Decision.DENY, ["mandate_revoked"]), t0)
        if mid in self._suspended and not human_approval:
            return self._finish(mandate, call, PolicyResult(
                Decision.DENY,
                [f"mandate_suspended:{self._suspended[mid]}",
                 "human_review_required"]), t0)
        if mid in self._suspended and human_approval:
            self.reinstate(mid)   # a human vouched; clear and re-evaluate

        # 3. velocity anomaly (pre-policy: runaway loops die here)
        v = self._anomaly.observe_call(mid)
        if v.anomalous:
            if self._circuit_breaker:
                self._suspended[mid] = v.reasons[0]
            return self._finish(mandate, call, PolicyResult(
                Decision.DENY, ["anomaly:" + r for r in v.reasons]), t0)

        # 4. content risk scan (DLP-lite) — secrets don't leave, full stop
        findings = self._scanner.scan(call)
        if findings:
            return self._finish(mandate, call, PolicyResult(
                Decision.DENY,
                ["content_risk:" + f.kind for f in findings]), t0)

        # 5. policy engine (grants, constraints, audience, budget, intent, HIL)
        state = self._state_for(mid)
        result = self._policy.evaluate(mandate, state, call)

        effective = result.decision
        reasons = list(result.reasons)
        if result.decision == Decision.STEP_UP and human_approval:
            effective = Decision.ALLOW
            reasons.append("human_approval_supplied")

        return self._finish(
            mandate, call, PolicyResult(effective, reasons), t0,
            state=state)

    def _finish(
        self, mandate, call: ToolCall, result: PolicyResult, t0: float,
        state: TaskState | None = None,
    ) -> BrokerDecision:
        mid = mandate.mandate_id
        effective = result.decision
        reasons = list(result.reasons)
        would_deny = effective == Decision.DENY

        # deny-probing feeds the circuit breaker (only when enforcing)
        if not self.shadow_mode:
            d = self._anomaly.observe_decision(mid, denied=would_deny)
            if d.anomalous and self._circuit_breaker:
                self._suspended[mid] = d.reasons[0]
                reasons.extend("anomaly:" + r for r in d.reasons)

        # shadow mode: record the verdict but allow the action (no token
        # is minted — the caller proceeds with its own credentials)
        if self.shadow_mode and would_deny:
            reasons.append("shadow_mode_not_enforced")
            effective = Decision.ALLOW

        token = None
        if effective == Decision.ALLOW and not (self.shadow_mode and would_deny):
            token = self._issuer.issue(
                mandate_id=mid,
                tool=call.tool,
                params=call.params,
                audience=call.audience or "n/a",
                actor=mandate.agent_id,          # v0.2: token bound to agent
            )
            if call.amount is not None and state is not None:
                state.spent += call.amount

        latency_ms = (time.perf_counter() - t0) * 1000.0
        entry = self._audit.append(
            mandate_id=mid, tool=call.tool, params=call.params,
            decision=("SHADOW_DENY" if (self.shadow_mode and would_deny)
                      else effective.value),
            reasons=reasons, token_jti=token.jti if token else None,
            latency_ms=latency_ms,
        )
        return BrokerDecision(
            decision=effective, reasons=reasons, token=token, audit=entry,
            enforced=not self.shadow_mode, would_deny=would_deny,
        )
