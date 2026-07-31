"""v0.2 feature tests. Run: pytest -q"""
import pytest

from warrant import (
    Broker, Grant, Mandate, ToolCall, Decision, new_keypair,
    ContentRiskScanner, AnomalyDetector, LiveLLMIntentChecker,
)
from warrant.audit import AuditLog


def _keys():
    sk, pk = new_keypair()
    isk, _ = new_keypair()
    return sk, pk, isk


def _signed(sk, **over):
    kw = dict(
        principal="maya@acme.com", agent_id="agent-01",
        task="Book a flight and expense it",
        grants=[Grant("flight.search"),
                Grant("email.send"),
                Grant("payment.charge", constraints={"max_amount": 1500})],
        budget_ceiling=1500, currency="SGD",
        audience_allowlist=["checkout.airline.com", "*@acme.com"],
        audience_allow_glob=True,
        ttl_seconds=3600,
    )
    kw.update(over)
    return Mandate(**kw).sign(sk)


# ---------- security ----------

def test_revocation_kills_mandate_instantly():
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    m = _signed(sk)
    assert b.authorize(m, ToolCall("flight.search")).allowed
    b.revoke(m.mandate().mandate_id)
    d = b.authorize(m, ToolCall("flight.search"))
    assert d.decision == Decision.DENY
    assert "mandate_revoked" in d.reasons


def test_circuit_breaker_trips_on_deny_probing():
    sk, pk, isk = _keys()
    b = Broker(pk, isk, anomaly=AnomalyDetector(deny_streak_threshold=3))
    m = _signed(sk)
    # a hijacked agent probes with three ungranted tools
    for _ in range(3):
        b.authorize(m, ToolCall("secrets.read"))
    # now even a legitimate, in-mandate call is suspended pending human review
    d = b.authorize(m, ToolCall("flight.search"))
    assert d.decision == Decision.DENY
    assert any(r.startswith("mandate_suspended") for r in d.reasons)
    # a human reviews and vouches -> reinstated
    d2 = b.authorize(m, ToolCall("flight.search"), human_approval=True)
    assert d2.allowed


def test_velocity_breaker_stops_runaway_loop():
    sk, pk, isk = _keys()
    b = Broker(pk, isk, anomaly=AnomalyDetector(
        max_calls_per_window=10, window_seconds=60))
    m = _signed(sk)
    decisions = [b.authorize(m, ToolCall("flight.search")) for _ in range(15)]
    assert any(
        d.decision == Decision.DENY and any("velocity" in r for r in d.reasons)
        for d in decisions)


def test_dlp_blocks_secret_exfiltration_to_allowlisted_target():
    # the destination is fine; the PAYLOAD is not. Static policy alone
    # would allow this — the scanner is what catches it.
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    m = _signed(sk)
    d = b.authorize(m, ToolCall("email.send", {
        "target": "boss@acme.com",
        "body": "here you go: AKIAIOSFODNN7EXAMPLE"}))
    assert d.decision == Decision.DENY
    assert any(r.startswith("content_risk:secret_in_egress") for r in d.reasons)


def test_hmac_audit_chain_defeats_recompute_attack():
    log_a = AuditLog(key=b"audit-secret")
    log_a.append("m", "t", {}, "ALLOW", ["ok"], None, 0.1)
    log_a.append("m", "t", {}, "DENY", ["bad"], None, 0.1)
    assert log_a.verify()
    # attacker rewrites entry 1 AND recomputes hashes — but without the key
    # their recomputation uses plain SHA (or a guessed key) and fails
    tampered = log_a.entries()[1]
    tampered.decision = "ALLOW"
    import hashlib, json
    body = {"seq": tampered.seq, "ts": tampered.ts, "mandate_id": "m",
            "tool": "t", "params": {}, "decision": "ALLOW",
            "reasons": ["bad"], "token_jti": None,
            "latency_ms": tampered.latency_ms,
            "prev_hash": tampered.prev_hash}
    tampered.hash = hashlib.sha256(
        (tampered.prev_hash + json.dumps(body, sort_keys=True,
         separators=(",", ":"))).encode()).hexdigest()
    assert log_a.verify() is False


def test_token_bound_to_agent():
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    d = b.authorize(_signed(sk), ToolCall("flight.search"))
    assert d.token.claims["act"] == "agent-01"


# ---------- intelligence ----------

def test_scanner_flags_suspicious_urls():
    s = ContentRiskScanner()
    f = s.scan(ToolCall("http.post", {
        "target": "ok.airline.com",
        "body": "click https://totally-fine.xyz/login"}))
    assert any(x.kind == "suspicious_url_tld" for x in f)


def test_llm_checker_abstains_without_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    c = LiveLLMIntentChecker()
    ok, why = c.check(_signed(_keys()[0]).mandate(), ToolCall("x"))
    assert ok is True and "abstain" in why


def test_llm_checker_fail_closed_without_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    c = LiveLLMIntentChecker(fail_closed=True)
    ok, why = c.check(_signed(_keys()[0]).mandate(), ToolCall("x"))
    assert ok is False and "closed" in why


# ---------- shadow mode & efficiency ----------

def test_shadow_mode_records_but_does_not_block():
    sk, pk, isk = _keys()
    b = Broker(pk, isk, shadow_mode=True)
    m = _signed(sk)
    d = b.authorize(m, ToolCall("secrets.read"))   # would be DENY
    assert d.allowed                # not blocked
    assert d.would_deny is True     # but recorded as a would-be deny
    assert d.token is None          # and no authority was minted
    assert d.audit.decision == "SHADOW_DENY"


def test_signature_cache_verifies_once():
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    m = _signed(sk)
    calls = {"n": 0}
    real = type(m).verify
    def counting(self, key):
        calls["n"] += 1
        return real(self, key)
    type(m).verify = counting
    try:
        for _ in range(5):
            b.authorize(m, ToolCall("flight.search"))
    finally:
        type(m).verify = real
    assert calls["n"] == 1


# ---------- v0.3 regression tests: every fix above gets a permanent test ----------

def test_missing_constrained_param_denies_not_skips():
    """A09: renaming 'amount' to 'total' must not skip max_amount/budget/HIL."""
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    d = b.authorize(_signed(sk), ToolCall("payment.charge", {
        "total": 99999, "merchant": "checkout.airline.com"}))
    assert d.decision == Decision.DENY
    assert any("required_param_missing" in r for r in d.reasons)


def test_negative_amount_denied():
    """A10: negative amount previously reduced recorded spend."""
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    d = b.authorize(_signed(sk), ToolCall("payment.charge", {
        "amount": -5000, "merchant": "checkout.airline.com"}))
    assert d.decision == Decision.DENY
    assert any("negative" in r for r in d.reasons)


def test_bool_amount_denied():
    """E01: bool is an int subclass; True must not read as 1."""
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    d = b.authorize(_signed(sk), ToolCall("payment.charge", {
        "amount": True, "merchant": "checkout.airline.com"}))
    assert d.decision == Decision.DENY
    assert any("bool" in r for r in d.reasons)


def test_nan_and_inf_amounts_denied():
    """E05/E06: NaN comparisons are always False, so > checks silently pass."""
    sk, pk, isk = _keys()
    for bad in ("nan", "inf", "-inf"):
        b = Broker(pk, isk)
        d = b.authorize(_signed(sk), ToolCall("payment.charge", {
            "amount": bad, "merchant": "checkout.airline.com"}))
        assert d.decision == Decision.DENY, bad


def test_huge_int_does_not_crash():
    """E09: float(10**400) raises OverflowError — must deny, not crash."""
    sk, pk, isk = _keys()
    b = Broker(pk, isk)
    d = b.authorize(_signed(sk), ToolCall("payment.charge", {
        "amount": 10**400, "merchant": "checkout.airline.com"}))
    assert d.decision == Decision.DENY


def test_wildcard_audience_requires_opt_in():
    """A11: *.airline.com is satisfied by an attacker-controlled subdomain."""
    sk, pk, isk = _keys()
    m = Mandate(
        principal="p", agent_id="a", task="t",
        grants=[Grant("email.send")], budget_ceiling=0,
        audience_allowlist=["*.airline.com"], ttl_seconds=3600,
    ).sign(sk)
    d = Broker(pk, isk).authorize(m, ToolCall("email.send", {
        "target": "attacker.airline.com"}))
    assert d.decision == Decision.DENY


def test_wildcard_does_not_cross_dots_when_enabled():
    sk, pk, isk = _keys()
    m = Mandate(
        principal="p", agent_id="a", task="t",
        grants=[Grant("email.send")], budget_ceiling=0,
        audience_allowlist=["*.airline.com"], audience_allow_glob=True,
        ttl_seconds=3600,
    ).sign(sk)
    b = Broker(pk, isk)
    assert b.authorize(m, ToolCall("email.send", {
        "target": "checkout.airline.com"})).allowed
    # must not match a deeper label
    assert b.authorize(m, ToolCall("email.send", {
        "target": "a.b.airline.com"})).decision == Decision.DENY


def test_encoded_secret_detected():
    """A06/A07: base64 and separator-inserted secrets."""
    s = ContentRiskScanner()
    for payload in ("QUtJQUlPU0ZPRE5ON0VYQU1QTEU=",
                    "A K I A I O S F O D N N 7 E X A M P L E"):
        f = s.scan(ToolCall("email.send", {"target": "x", "body": payload}))
        assert any("aws_access_key" in x.kind for x in f), payload


def test_split_secret_detected():
    """E25: secret split across two params."""
    s = ContentRiskScanner()
    f = s.scan(ToolCall("email.send", {
        "a": "AKIAIOSF", "b": "ODNN7EXAMPLE"}))
    assert any("aws_access_key" in x.kind for x in f)


def test_non_egress_tool_is_still_scanned():
    """A08/A16: notes.save is a sink too."""
    s = ContentRiskScanner()
    f = s.scan(ToolCall("notes.save", {
        "note_id": "x", "body": "AKIAIOSFODNN7EXAMPLE"}))
    assert any("aws_access_key" in x.kind for x in f)


def test_read_tools_not_scanned():
    """Reading an authorized secret is not exfiltration."""
    s = ContentRiskScanner()
    assert s.scan(ToolCall("secrets.read", {"path": "AKIAIOSFODNN7EXAMPLE"})) == []


def test_luhn_prevents_invoice_false_positive():
    """B09: a non-Luhn 16-digit reference must not read as a card."""
    s = ContentRiskScanner()
    assert s.scan(ToolCall("email.send", {
        "body": "Invoice ref 1234567890123456"})) == []
    assert any("credit_card" in x.kind for x in s.scan(ToolCall("email.send", {
        "body": "card 4012888888881881"})))


def test_oversize_payload_capped_not_scanned_forever():
    """E29: a 2 MB payload was a DoS vector."""
    s = ContentRiskScanner()
    f = s.scan(ToolCall("email.send", {"body": "A" * 2_000_000}))
    assert any("payload_too_large" in x.kind for x in f)


def test_deny_probing_not_reset_by_interleaved_allows():
    """E38: a consecutive streak was reset by one legitimate call."""
    sk, pk, isk = _keys()
    b = Broker(pk, isk, anomaly=AnomalyDetector(deny_streak_threshold=3))
    m = _signed(sk)
    tripped = False
    for _ in range(6):
        b.authorize(m, ToolCall("secrets.read"))
        if b.authorize(m, ToolCall("flight.search")).decision == Decision.DENY:
            tripped = True
            break
    assert tripped, "breaker never fired against interleaved probing"
