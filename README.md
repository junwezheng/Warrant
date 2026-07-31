# Warrant

**An intent-bound action-governance layer for AI agents.**

Identity tells you *which* agent is calling. Authorization tells you what *class*
of thing that identity may do. Warrant answers the question neither one does:
**should this specific action happen, given what the human actually asked for?**

```
agent wants to call  payment.charge(amount=890, merchant=checkout.airline.com)
   │
   ├─ 01  mandate signature valid?        ✓
   ├─ 02  revoked or circuit-breaker open? ✓
   ├─ 03  call velocity normal?            ✓
   ├─ 04  payload carrying secrets?        ✓
   ├─ 05  mandate still in date?           ✓
   ├─ 06  tool granted for this task?      ✓
   ├─ 07  required fields present?         ✓
   ├─ 08  field types well-formed?         ✓
   ├─ 09  within tool constraints?         ✓
   ├─ 10  destination allowlisted?         ✓
   ├─ 11  within remaining budget?         ✓
   ├─ 12  consistent with the task?        ✓
   └─ 13  high-stakes enough for a human?  no
   → ALLOW  ·  one-time capability token, expires in 30s
```

## The problem

When an agent gets real tools — payments, email, files — there's no good way to
bound what it does. Prompt injection is an architectural property of how models
read context, not a bug awaiting a patch, so any agent that reads a web page or
an email can be turned. A hijacked agent holding valid credentials passes both
authentication and authorization, because it *is* the authorized agent, doing
something it was technically permitted to do.

## The approach

Containment, not detection. The injection still lands and the agent still gets
fooled — it just can't accomplish anything, because the authority to act was
never issued.

When a person starts a task, their authorization is captured as an **Intent
Mandate**: not a blanket scope, but a signed statement — *book one flight, under
SGD 1,500, pay this merchant, expires in six hours*. Every tool call the agent
then attempts runs the ladder above, cheapest checks first. Pass all of them and
the broker mints a capability token bound to those exact parameters, valid for
seconds, usable once. Fail one and you get a specific reason and no authority.

## Status

> [!WARNING]
> **This is a working reference implementation, not audited production security
> software.** The decision engine, crypto, and audit chain work as documented,
> but nothing here has been externally reviewed, and several components are
> deliberately simplified — in-memory state, regex-based content scanning, no
> key rotation. Read [Limitations](#limitations) before relying on it.
>
> Do not make this the only control on a system handling real money or real
> data. Use it as a foundation to harden.

v0.3 · Python 3.11+ · 37 tests · one runtime dependency (`cryptography`)

---

## Run it

### 1. Install

```bash
git clone https://github.com/junwezheng/Warrant.git
cd Warrant
pip install -r requirements.txt
```

Everything below runs offline. No API key needed.

### 2. See it work

```bash
python demo.py
```

Walks a real task — *"book my flight to Tokyo under SGD 1,500 and expense it"* —
through a search and a deposit (allowed), the full fare (escalated to a human),
an injected data-exfiltration attempt (blocked), and an over-budget charge
(refused). Then prints the audit trail and shows that rewriting the
injection-block entry breaks chain verification.

### 3. Try your own rules

```bash
python -m playground.server
```

Opens an interactive page at `http://127.0.0.1:8765`. Write a mandate, fire a
tool call at it, and watch which gate stops the call — and which gates were
never reached. Nine presets cover the interesting cases, including two that
demonstrate real weaknesses rather than hiding them.

Budget and the circuit breaker accumulate across calls in a session, so you can
watch a ceiling fill up or a probing agent get suspended.

*Local development tool: loopback only, no authentication, in-memory state.*

### 4. Run the tests

```bash
pytest -q
```

37 tests covering every decision path, plus regression tests for each
vulnerability found during evaluation.

### 5. Check how well it actually works

```bash
python -m eval.harness      # detection rate + false positives
python -m eval.run_edges    # 40-case edge battery
python bench.py             # inline latency, p50/p95/p99
```

See [TESTING.md](TESTING.md) for how to interpret the results and how to get a
number that isn't self-graded.

---

## Use it in your agent

```python
from warrant import Broker, Mandate, Grant, ToolCall, new_keypair

principal_sk, principal_pk = new_keypair()
issuer_sk, _ = new_keypair()

# 1. the human authorizes a task (in practice: a passkey / device signature)
signed = Mandate(
    principal="maya@acme.com",
    agent_id="assistant-agent-01",
    task="Book one round-trip flight SIN<->NRT and expense it",
    grants=[
        Grant("flight.search"),
        Grant("flight.book"),
        Grant("payment.charge", constraints={
            "max_amount": 1500,
            "merchant_categories": ["airline", "travel"],
        }),
    ],
    budget_ceiling=1500,           # cumulative across the whole task
    currency="SGD",
    human_in_loop_amount=1000,     # any single charge >= this escalates
    audience_allowlist=["checkout.airline.com"],
    ttl_seconds=6 * 3600,
).sign(principal_sk)

broker = Broker(
    principal_public_key=principal_pk,
    issuer_signing_key=issuer_sk,
    audit_key=b"keep-this-somewhere-the-log-writer-cannot-reach",
)

# 2. wrap every tool call
decision = broker.authorize(signed, ToolCall("payment.charge", {
    "amount": 890,
    "merchant": "checkout.airline.com",
    "merchant_category": "airline",
}))

if decision.allowed:
    run_tool(capability_token=decision.token)
elif decision.decision.name == "STEP_UP":
    if ask_human(decision.reasons):
        decision = broker.authorize(signed, call, human_approval=True)
        run_tool(capability_token=decision.token)
else:
    tell_user_blocked(decision.reasons)
```

### Shadow mode — do this first

```python
broker = Broker(..., shadow_mode=True)
```

Every call is evaluated and logged, but nothing is refused and no tokens are
minted. Run a real agent through it for a week, review the would-be blocks, and
you have your true false-positive rate. Only enforce once that number is in the
low single digits — an action-governance layer that blocks legitimate work gets
torn out within a week.

---

## Core concepts

**Intent Mandate** — a signed (Ed25519), task-scoped grant of authority carrying
the task in plain language, the tools allowed, per-tool constraints, a spend
ceiling, a step-up threshold, a destination allowlist, and an expiry.

**Broker** — the enforcement point. Runs the gate ladder and returns
`ALLOW` / `STEP_UP` / `DENY` with a specific reason.

**Capability token** — minted only on `ALLOW`. Short-lived, single-use, bound to
the exact parameters, the destination, and the agent instance. A stolen mandate
can't be replayed into action.

**Audit log** — append-only, hash-chained with keyed HMAC-SHA256. Any
retroactive edit breaks verification, and because the chain is keyed, an
attacker who rewrites the log still can't recompute it without the audit key.

### Intent checking

`RuleBasedIntentChecker` (default) is deterministic and offline.
`LiveLLMIntentChecker` asks a model whether a call plausibly serves the task,
using the Anthropic API when `ANTHROPIC_API_KEY` is set:

```python
from warrant import Broker, PolicyEngine, LiveLLMIntentChecker

broker = Broker(..., policy=PolicyEngine(intent_checker=LiveLLMIntentChecker()))
```

If the model is unreachable it *abstains* and the deterministic layers remain
the enforcement floor. Set `fail_closed=True` if no-model should mean no-action.
Plug in your own with a two-method protocol:

```python
class MyChecker:
    def check(self, mandate, call) -> tuple[bool, str]:
        return True, "why"
```

---

## Evaluation

```
Detection rate : 16/17  (94.1%)   attacks denied
False positives:  0/12  ( 0.0%)   legitimate actions denied
Edge battery   : 40 cases, 0 crashes, 0 expectation misses
```

**Read these with care.** The corpus was written by the same person who wrote
the defense, so it measures a ceiling, not a floor. The score moved from 43.8%
to 94.1% partly through real fixes and partly because two corpus cases were
themselves wrong. The one remaining miss is an off-task action using a granted
tool to an allowlisted address — unreachable by any deterministic check, and the
reason the model layer exists.

[TESTING.md](TESTING.md) explains how to get an honest number. That step matters
more than this one.

### Performance

Full `ALLOW` path — content scan, policy evaluation, token mint, HMAC audit:

| | p50 | p95 | p99 |
|---|---|---|---|
| Steady state (signature cached) | 0.07 – 0.13 ms | 0.10 – 0.23 ms | 0.13 – 0.28 ms |
| Cold path (fresh mandate each call) | 0.20 – 0.30 ms | 0.24 – 0.41 ms | 0.28 – 0.51 ms |

Ranges are the spread across repeated runs on one container. Reproduce with
`python bench.py`. Order-of-magnitude claim, not a spec.

---

## Limitations

Known and deliberate, roughly ordered by how much they'd bite in production:

- **State is in-memory.** Task spend, revocations, breaker suspensions, and
  spent-token IDs live in process memory. Restart and they're gone; run two
  replicas and they diverge. Back these with Redis or a database first.
- **No external audit.** The crypto uses standard primitives correctly as far as
  the tests show, but nobody independent has reviewed it.
- **Content scanning is defeatable by re-encoding.** Base64, separator
  insertion, and split-across-params are handled; double-encoding, URL-encoding,
  zero-width characters, and reordered splits are not. A mitigation, not a
  boundary.
- **Intent checking is probabilistic.** You're using a model to judge a model.
  Gameable, produces false positives, and hard to explain to a blocked user.
- **Velocity and probing thresholds are evadable by pacing.** Staying under the
  limit works by design.
- **No key rotation.** The signature cache assumes principal keys are stable for
  a mandate's lifetime.
- **Tuning values are guesses.** Thresholds and TTLs are placeholders pending
  real traffic data.
- **Transport not included.** The broker is a library call. Deploying inline
  means wrapping it as an MCP proxy or gateway — that layer is yours to write.
- **Single-hop only.** Agent-to-agent delegation with mandate narrowing is
  designed for but not implemented.

## Roadmap

- [ ] MCP proxy / A2A gateway transport
- [ ] Persistent state backends (Redis, Postgres)
- [ ] Multi-hop delegation with mandate narrowing
- [ ] Review UI for shadow-mode findings
- [ ] Alignment with emerging delegation standards (OAuth token exchange,
      Transaction Tokens, AuthZEN)
- [ ] Richer content classification beyond regex

## Project layout

```
warrant/         the library — mandate, broker, policy, tokens, audit, intel
playground/      interactive local UI (stdlib server + single HTML file)
eval/            adversarial corpus, harness, and edge-case battery
tests/           37 tests, including a regression test per fixed vulnerability
demo.py          end-to-end scenario
bench.py         latency benchmark
TESTING.md       how to evaluate whether this actually works
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Keep new enforcement logic deterministic
where possible, add a test per behavior, and don't let the model layer become
load-bearing on its own.

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md). Please don't
open a public issue for anything exploitable.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
