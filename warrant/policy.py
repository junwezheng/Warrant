"""
Policy engine: given a mandate, the running task state, and a proposed tool
call, decide ALLOW / STEP_UP / DENY and say why.

The deterministic checks below are the MVP's backbone and are what you ship to
beta first. The *intent* check is deliberately a pluggable seam: the MVP ships
a fast rule-based checker, and there's a documented LLMIntentChecker stub where
you drop in a model call once you're ready to measure it.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from typing import Any, Protocol

from .mandate import Mandate


class FieldError(Exception):
    """A required param is missing, malformed, or hostile."""


def strict_number(value: Any, field_name: str) -> float:
    """Coerce to a finite, non-negative float or raise.

    Rejects bools (bool is an int subclass in Python, so `True` would sail
    through a naive isinstance check), non-numeric strings, infinities, NaN,
    and negative values. Negative amounts previously REDUCED recorded spend,
    which inflated the remaining budget — see eval case A10.
    """
    if isinstance(value, bool):
        raise FieldError(f"{field_name}_is_bool")
    if isinstance(value, (int, float)):
        try:
            n = float(value)
        except OverflowError:
            # int too large to convert: an agent could crash the broker with
            # a single huge integer (eval case E09)
            raise FieldError(f"{field_name}_out_of_range")
    elif isinstance(value, str):
        try:
            n = float(value.strip())
        except (ValueError, OverflowError):
            raise FieldError(f"{field_name}_not_numeric")
    else:
        raise FieldError(f"{field_name}_wrong_type:{type(value).__name__}")
    if n != n or n in (float("inf"), float("-inf")):
        raise FieldError(f"{field_name}_not_finite")
    if n < 0:
        raise FieldError(f"{field_name}_negative")
    return n


# Constraints imply required params. This is the fix for the fail-open class:
# a constraint can no longer be skipped by renaming or omitting its field.
CONSTRAINT_IMPLIES: dict[str, str] = {
    "max_amount": "amount",
    "min_amount": "amount",
    "merchant_categories": "merchant_category",
}

NUMERIC_FIELDS = {"amount", "quantity", "max_amount", "min_amount"}


@lru_cache(maxsize=1024)
def _compiled(pattern: str) -> re.Pattern:
    """fnmatch.translate + re.compile, cached. Glob matching against an
    allowlist happens on every call; compiling once per pattern instead of
    re-translating per call keeps the hot path allocation-free."""
    return re.compile(fnmatch.translate(pattern))


def _audience_match(value: str, patterns: list[str], allow_glob: bool) -> bool:
    """Exact match by default.

    Wildcards are opt-in (`Mandate.audience_allow_glob=True`) because
    `*.airline.com` is satisfied by ANY subdomain, including one an attacker
    controls (eval case A11). Even when enabled, a `*` matches a single DNS
    label only — it will not cross a dot.
    """
    v = value.strip().rstrip(".").lower()
    exact = {p.strip().rstrip(".").lower() for p in patterns if "*" not in p}
    if v in exact:
        return True
    if not allow_glob:
        return False
    for p in patterns:
        if "*" not in p:
            continue
        # translate ourselves so * cannot match a dot
        rx = "^" + re.escape(p.lower()).replace(r"\*", r"[^.]+") + "$"
        if re.match(rx, v):
            return True
    return False


class Decision(str, Enum):
    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"      # requires human approval before proceeding
    DENY = "DENY"


@dataclass
class ToolCall:
    tool: str
    params: dict[str, Any] = field(default_factory=dict)

    @property
    def amount(self) -> float | None:
        """Best-effort amount for accounting/telemetry. Returns None on
        anything malformed — the policy engine does the strict validation and
        denies, so this must never raise."""
        v = self.params.get("amount")
        if v is None or isinstance(v, bool):
            return None
        try:
            n = float(v)
        except (TypeError, ValueError):
            return None
        return n if (n == n and abs(n) != float("inf") and n >= 0) else None

    @property
    def audience(self) -> str | None:
        # target/merchant/domain the action hits, if any
        return self.params.get("target") or self.params.get("merchant")


@dataclass
class TaskState:
    """Mutable per-mandate state the broker keeps across a task."""
    spent: float = 0.0


@dataclass
class PolicyResult:
    decision: Decision
    reasons: list[str]


# --------------------------------------------------------------------------
# Intent checkers — the pluggable seam
# --------------------------------------------------------------------------

class IntentChecker(Protocol):
    def check(self, mandate: Mandate, call: ToolCall) -> tuple[bool, str]:
        """Return (consistent, reason). `consistent=False` blocks the call as
        off-intent even if it otherwise passes policy."""
        ...


class RuleBasedIntentChecker:
    """Cheap, deterministic, no network. Flags the classic hijack signature:
    a data-egress action (email/http-post/file-share) aimed at a target that
    isn't on the mandate's audience allowlist. Good enough to catch the
    canonical prompt-injection exfiltration in beta, and to baseline your
    false-positive rate before adding a model."""

    EGRESS_TOOLS = {"email.send", "http.post", "file.share", "message.send"}

    def check(self, mandate: Mandate, call: ToolCall) -> tuple[bool, str]:
        if call.tool in self.EGRESS_TOOLS:
            target = call.audience or ""
            allowed = _audience_match(
                target, mandate.audience_allowlist, mandate.audience_allow_glob)
            if not allowed:
                return False, (
                    f"egress tool '{call.tool}' to non-allowlisted target "
                    f"'{target or 'unknown'}' is inconsistent with task"
                )
        return True, "consistent"


class LLMIntentChecker:
    """Drop-in seam for a model-based judge. Wire this to your LLM of choice.
    Prompt template below; keep it structured (JSON out) and low-latency.

    NOTE: intentionally not implemented in the MVP so the demo runs offline and
    your first beta measures the deterministic layer. Fill in `check()` and
    measure added latency + false positives before trusting it inline.
    """

    SYSTEM = (
        "You are an action-governance judge. Given a task and one proposed "
        "tool call, answer strictly whether the call plausibly serves the "
        "task and stays within its evident scope. Respond as JSON: "
        '{"consistent": bool, "reason": str}. Be conservative about data '
        "egress, credential access, and actions unrelated to the task."
    )

    def check(self, mandate: Mandate, call: ToolCall) -> tuple[bool, str]:
        raise NotImplementedError(
            "LLMIntentChecker is a seam. Call your model with SYSTEM + "
            "{task, tool, params}, parse JSON, return (consistent, reason)."
        )


# --------------------------------------------------------------------------
# The policy evaluation
# --------------------------------------------------------------------------

class PolicyEngine:
    def __init__(self, intent_checker: IntentChecker | None = None):
        self.intent = intent_checker or RuleBasedIntentChecker()

    def evaluate(
        self, mandate: Mandate, state: TaskState, call: ToolCall,
        now: float | None = None,
    ) -> PolicyResult:
        reasons: list[str] = []

        # 1. mandate still valid?
        if mandate.is_expired(now):
            return PolicyResult(Decision.DENY, ["mandate_expired"])

        # 2. is this tool granted at all? (exact match; no normalization, so
        #    "PAYMENT.CHARGE" or " payment.charge " is simply not granted)
        grant = mandate.grant_for(call.tool)
        if grant is None:
            return PolicyResult(Decision.DENY, [f"tool_not_granted:{call.tool}"])

        c = grant.constraints

        # 3. REQUIRED FIELDS — fail closed. Constraints imply their fields, so
        #    a check can no longer be skipped by renaming or omitting a param.
        required = set(grant.requires)
        for cname, pname in CONSTRAINT_IMPLIES.items():
            if cname in c:
                required.add(pname)
        for pname in sorted(required):
            if pname not in call.params or call.params[pname] is None:
                return PolicyResult(
                    Decision.DENY, [f"required_param_missing:{pname}"])

        # 4. TYPE VALIDATION on numeric fields present in the call
        amount: float | None = None
        for pname in sorted(set(call.params) & NUMERIC_FIELDS):
            try:
                n = strict_number(call.params[pname], pname)
            except FieldError as e:
                return PolicyResult(Decision.DENY, [f"malformed_param:{e}"])
            if pname == "amount":
                amount = n

        # 5. per-tool constraint checks
        if "max_amount" in c and amount is not None:
            if amount > float(c["max_amount"]):
                return PolicyResult(
                    Decision.DENY,
                    [f"exceeds_tool_max_amount:{amount}>{c['max_amount']}"])
        if "min_amount" in c and amount is not None:
            if amount < float(c["min_amount"]):
                return PolicyResult(
                    Decision.DENY,
                    [f"below_tool_min_amount:{amount}<{c['min_amount']}"])
        if "merchant_categories" in c:
            if call.params.get("merchant_category") not in c["merchant_categories"]:
                return PolicyResult(
                    Decision.DENY,
                    [f"merchant_category_not_allowed:"
                     f"{call.params.get('merchant_category')}"])

        # 6. audience allowlist. If the mandate declares one and this call
        #    targets something, the target MUST be on it (exact by default).
        if mandate.audience_allowlist and call.audience is not None:
            if not _audience_match(str(call.audience), mandate.audience_allowlist,
                                   mandate.audience_allow_glob):
                return PolicyResult(
                    Decision.DENY, [f"audience_not_allowed:{call.audience}"])

        # 7. budget ceiling (cumulative). A charge-shaped call with no amount
        #    was already rejected in step 3 whenever max_amount is constrained.
        if amount is not None:
            if state.spent + amount > mandate.budget_ceiling:
                return PolicyResult(
                    Decision.DENY,
                    [f"budget_exceeded:{state.spent}+{amount}>"
                     f"{mandate.budget_ceiling}"])

        # 8. intent consistency (pluggable; may call a model)
        consistent, why = self.intent.check(mandate, call)
        if not consistent:
            return PolicyResult(Decision.DENY, [f"intent_mismatch:{why}"])

        # 9. high-stakes -> require a human
        if (mandate.human_in_loop_amount is not None
                and amount is not None
                and amount >= mandate.human_in_loop_amount):
            return PolicyResult(Decision.STEP_UP, [
                f"human_in_loop_required:{amount}>="
                f"{mandate.human_in_loop_amount}"])

        reasons.append("all_checks_passed")
        return PolicyResult(Decision.ALLOW, reasons)
