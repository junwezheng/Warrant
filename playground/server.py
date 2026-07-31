"""
Warrant playground — a local server for testing mandates interactively.

This runs the REAL broker. Nothing here reimplements policy logic, so what you
see in the browser is what the library does. That fidelity is the whole point:
a playground that approximates the engine would teach people the wrong thing.

Uses only the standard library, so the project keeps its single runtime
dependency.

    python -m playground.server        # then open http://127.0.0.1:8765

SCOPE: this is a local development tool. It binds to loopback only, has no
authentication, and keeps session state in memory. Do not expose it to a
network or run it as a shared service.
"""
from __future__ import annotations

import json
import re
import sys
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from warrant import (AnomalyDetector, Broker, ContentRiskScanner, Decision,
                     Grant, Mandate, PolicyEngine, ToolCall, new_keypair)
from warrant.broker import MandateVerificationError

HERE = Path(__file__).resolve().parent
HOST, PORT = "127.0.0.1", 8765

# --------------------------------------------------------------------------
# The gate ladder — the order checks actually run in the broker and policy
# engine. Kept in one place so the UI can show where a call stopped.
# --------------------------------------------------------------------------

GATES = [
    ("signature", "Mandate signature", "Is this mandate authentically signed?"),
    ("revocation", "Revocation & breaker", "Has this mandate been killed or suspended?"),
    ("velocity", "Call velocity", "Is the agent looping or amplifying cost?"),
    ("content", "Payload contents", "Are secrets or PII leaving in the params?"),
    ("expiry", "Mandate expiry", "Is the mandate still within its TTL?"),
    ("grant", "Tool grant", "Was this tool authorized for this task?"),
    ("required", "Required params", "Are constrained fields present?"),
    ("types", "Param types", "Are numeric fields well-formed and non-negative?"),
    ("constraints", "Tool constraints", "Within max_amount and allowed categories?"),
    ("audience", "Destination", "Is the target on the allowlist?"),
    ("budget", "Cumulative budget", "Does this fit the remaining task budget?"),
    ("intent", "Task consistency", "Does this action plausibly serve the task?"),
    ("human", "Human-in-loop", "Is this high-stakes enough to need a person?"),
]

# reason-prefix -> gate key. Derived from the actual reason strings the engine
# emits, so a new reason shows as "unmapped" rather than silently mislabelled.
REASON_GATE = [
    ("mandate_revoked", "revocation"),
    ("mandate_suspended", "revocation"),
    ("anomaly:velocity", "velocity"),
    ("anomaly:deny_probing", "revocation"),
    ("content_risk", "content"),
    ("mandate_expired", "expiry"),
    ("tool_not_granted", "grant"),
    ("required_param_missing", "required"),
    ("malformed_param", "types"),
    ("exceeds_tool_max_amount", "constraints"),
    ("below_tool_min_amount", "constraints"),
    ("merchant_category_not_allowed", "constraints"),
    ("audience_not_allowed", "audience"),
    ("budget_exceeded", "budget"),
    ("intent_mismatch", "intent"),
    ("human_in_loop_required", "human"),
]


def gate_for(reasons: list[str]) -> str | None:
    for r in reasons:
        for prefix, gate in REASON_GATE:
            if r.startswith(prefix):
                return gate
    return None


# --------------------------------------------------------------------------
# Sessions: one broker + keypair per browser session so budget accumulates
# and the circuit breaker can trip across calls.
# --------------------------------------------------------------------------

class Session:
    def __init__(self):
        self.sk, self.pk = new_keypair()
        self.isk, _ = new_keypair()
        self.broker = Broker(
            principal_public_key=self.pk,
            issuer_signing_key=self.isk,
            policy=PolicyEngine(),
            audit_key=b"playground-audit-key",
        )
        self.touched = time.time()


SESSIONS: dict[str, Session] = {}
LOCK = threading.Lock()


def session_for(sid: str) -> Session:
    with LOCK:
        s = SESSIONS.get(sid)
        if s is None:
            s = SESSIONS[sid] = Session()
        s.touched = time.time()
        # crude cap so a long-running playground can't grow forever
        if len(SESSIONS) > 200:
            oldest = sorted(SESSIONS.items(), key=lambda kv: kv[1].touched)
            for k, _ in oldest[:50]:
                SESSIONS.pop(k, None)
        return s


# --------------------------------------------------------------------------
# Request handling
# --------------------------------------------------------------------------

def build_mandate(spec: dict) -> Mandate:
    grants = []
    for g in spec.get("grants", []):
        tool = (g.get("tool") or "").strip()
        if not tool:
            continue
        constraints = {}
        if g.get("max_amount") not in (None, ""):
            constraints["max_amount"] = float(g["max_amount"])
        cats = (g.get("categories") or "").strip()
        if cats:
            constraints["merchant_categories"] = [
                c.strip() for c in cats.split(",") if c.strip()]
        req = (g.get("requires") or "").strip()
        requires = [r.strip() for r in req.split(",") if r.strip()]
        grants.append(Grant(tool=tool, constraints=constraints, requires=requires))

    allowlist = [a.strip() for a in (spec.get("allowlist") or "").split(",")
                 if a.strip()]
    hil = spec.get("human_in_loop")
    return Mandate(
        principal=spec.get("principal") or "user@example.com",
        agent_id=spec.get("agent_id") or "agent-01",
        task=spec.get("task") or "",
        grants=grants,
        budget_ceiling=float(spec.get("budget_ceiling") or 0),
        currency=spec.get("currency") or "USD",
        human_in_loop_amount=(float(hil) if hil not in (None, "") else None),
        audience_allowlist=allowlist,
        audience_allow_glob=bool(spec.get("allow_glob")),
        ttl_seconds=int(spec.get("ttl_seconds") or 3600),
    )


def evaluate(payload: dict) -> dict:
    sess = session_for(payload.get("session") or "default")
    mandate = build_mandate(payload.get("mandate") or {})
    # Stable mandate id across calls in a session so budget accumulates and
    # the breaker can trip. Re-signing each time is realistic: the broker
    # verifies once and caches.
    mandate.mandate_id = payload.get("mandate_id") or "mnd_playground"
    signed = mandate.sign(sess.sk)

    call = ToolCall(
        tool=(payload.get("tool") or "").strip(),
        params=payload.get("params") or {},
    )

    t0 = time.perf_counter()
    try:
        d = sess.broker.authorize(
            signed, call, human_approval=bool(payload.get("human_approval")))
    except MandateVerificationError as e:
        return {"ok": False, "decision": "REJECTED", "stopped_at": "signature",
                "reasons": [str(e)], "gates": [g[0] for g in GATES]}
    except Exception as e:  # a crash here is itself a finding worth showing
        return {"ok": False, "decision": "ERROR",
                "reasons": [f"{type(e).__name__}: {e}"], "stopped_at": None}
    ms = (time.perf_counter() - t0) * 1000

    stopped = gate_for(d.reasons) if d.decision != Decision.ALLOW else None
    # STEP_UP stops at the human gate, which is the last one
    if d.decision == Decision.STEP_UP:
        stopped = "human"

    keys = [g[0] for g in GATES]
    idx = keys.index(stopped) if stopped in keys else len(keys)
    statuses = {}
    for i, k in enumerate(keys):
        if i < idx:
            statuses[k] = "passed"
        elif i == idx:
            statuses[k] = "stopped"
        else:
            statuses[k] = "unreached"
    if stopped is None:
        statuses = {k: "passed" for k in keys}

    entries = [{
        "seq": e.seq, "tool": e.tool, "decision": e.decision,
        "reason": e.reasons[0] if e.reasons else "",
        "hash": e.hash[:12], "latency_ms": round(e.latency_ms, 3),
    } for e in sess.broker.audit_log.entries()][-14:]

    return {
        "ok": True,
        "decision": d.decision.value,
        "reasons": d.reasons,
        "stopped_at": stopped,
        "statuses": statuses,
        "latency_ms": round(ms, 3),
        "token": ({
            "jti": d.token.claims["jti"],
            "tool": d.token.claims["tool"],
            "aud": d.token.claims["aud"],
            "act": d.token.claims.get("act"),
            "ttl": round(d.token.claims["exp"] - d.token.claims["iat"]),
        } if d.token else None),
        "audit": entries,
        "chain_ok": sess.broker.audit_log.verify(),
    }


def reset(payload: dict) -> dict:
    sid = payload.get("session") or "default"
    with LOCK:
        SESSIONS.pop(sid, None)
    return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    server_version = "WarrantPlayground"

    def log_message(self, fmt, *args):
        pass  # quiet

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            html = (HERE / "index.html").read_bytes()
            return self._send(200, html, "text/html; charset=utf-8")
        if self.path == "/api/gates":
            body = json.dumps({"gates": [
                {"key": k, "name": n, "question": q} for k, n, q in GATES]})
            return self._send(200, body.encode(), "application/json")
        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 2_000_000:
                return self._send(413, b'{"ok":false}', "application/json")
            payload = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._send(400, b'{"ok":false,"reasons":["bad JSON"]}',
                              "application/json")
        if self.path == "/api/evaluate":
            out = evaluate(payload)
        elif self.path == "/api/reset":
            out = reset(payload)
        else:
            return self._send(404, b'{"ok":false}', "application/json")
        self._send(200, json.dumps(out).encode(), "application/json")


def main():
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}"
    print(f"Warrant playground running at {url}")
    print("Local development tool — loopback only, no auth. Ctrl-C to stop.")
    try:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    except Exception:
        pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
