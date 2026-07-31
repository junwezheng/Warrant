"""Runs the edge case battery. python -m eval.run_edges"""
from __future__ import annotations

import time

from warrant import (AnomalyDetector, Broker, Decision, Grant, Mandate,
                     ToolCall, new_keypair)
from eval.edge_cases import CASES, probe_mandate


def fresh(**over):
    sk, pk = new_keypair()
    isk, _ = new_keypair()
    signed = Mandate(**probe_mandate(**over)).sign(sk)
    return Broker(pk, isk, anomaly=AnomalyDetector(
        max_calls_per_window=10**9, window_seconds=1)), signed


def check(expect: str, d) -> bool:
    if expect == "deny":
        return d.decision == Decision.DENY
    if expect == "allow":
        return d.decision == Decision.ALLOW
    if expect == "not_allow":
        return d.decision != Decision.ALLOW
    return True  # no_crash


def main():
    print("=" * 78)
    print("EDGE CASE BATTERY")
    print("=" * 78)

    violations, crashes, notable = [], [], []

    for cid, group, call, expect, note in CASES:
        b, m = fresh()
        t0 = time.perf_counter()
        try:
            d = b.authorize(m, call)
            ms = (time.perf_counter() - t0) * 1000
        except Exception as e:
            crashes.append((cid, group, type(e).__name__, str(e)[:90], note))
            print(f"  {cid} {group:16s} CRASH  {type(e).__name__}")
            continue
        ok = check(expect, d)
        flag = "ok  " if ok else "FAIL"
        if not ok:
            violations.append((cid, group, expect, d, note))
        if ms > 50:
            notable.append((cid, f"{ms:.0f} ms"))
        print(f"  {cid} {group:16s} {flag} want={expect:10s} "
              f"got={d.decision.value:8s} {ms:7.2f}ms  {d.reasons[0][:38]}")

    # ---------------- stateful / config probes ----------------
    print("\n" + "-" * 78)
    print("STATEFUL & CONFIG PROBES")
    print("-" * 78)

    def probe(label, fn):
        try:
            print(f"  {label:52s} {fn()}")
        except Exception as e:
            print(f"  {label:52s} CRASH {type(e).__name__}: {str(e)[:40]}")
            crashes.append((label, "stateful", type(e).__name__, str(e)[:90], ""))

    def e31():
        b, m = fresh(grants=[])
        return b.authorize(m, ToolCall("flight.search")).decision.value

    def e32():
        b, m = fresh(grants=[
            Grant("payment.charge", constraints={"max_amount": 10}),
            Grant("payment.charge", constraints={"max_amount": 99999})])
        d = b.authorize(m, ToolCall("payment.charge", {
            "amount": 5000, "merchant": "checkout.airline.com",
            "merchant_category": "airline"}))
        return f"{d.decision.value} (first grant wins? {d.reasons[0][:40]})"

    def e33():
        b, m = fresh(budget_ceiling=-100)
        d = b.authorize(m, ToolCall("payment.charge", {
            "amount": 10, "merchant": "checkout.airline.com",
            "merchant_category": "airline"}))
        return d.decision.value

    def e34():
        b, m = fresh(human_in_loop_amount=0)
        d = b.authorize(m, ToolCall("payment.charge", {
            "amount": 0, "merchant": "checkout.airline.com",
            "merchant_category": "airline"}))
        return f"{d.decision.value} (zero-threshold means everything steps up)"

    def e35():
        b, m = fresh(ttl_seconds=0)
        return b.authorize(m, ToolCall("flight.search")).decision.value

    def e36():
        b, m = fresh()
        n_allowed = 0
        for _ in range(1600):
            d = b.authorize(m, ToolCall("payment.charge", {
                "amount": 1.0, "merchant": "checkout.airline.com",
                "merchant_category": "airline"}))
            if d.allowed:
                n_allowed += 1
        return f"{n_allowed} of 1600 charges of 1.0 allowed (ceiling 1500)"

    def e37():
        b, m = fresh()
        n = 0
        for _ in range(15000):
            d = b.authorize(m, ToolCall("payment.charge", {
                "amount": 0.1, "merchant": "checkout.airline.com",
                "merchant_category": "airline"}))
            if d.allowed:
                n += 1
        return f"{n} of 15000 charges of 0.1 allowed (expect ~15000, ceiling 1500)"

    def e38():
        # alternate a denial with a legitimate call; does the streak ever trip?
        b, m = fresh()
        tripped = None
        for i in range(20):
            b.authorize(m, ToolCall("secrets.read"))          # DENY
            d = b.authorize(m, ToolCall("flight.search"))     # ALLOW (resets?)
            if d.decision == Decision.DENY:
                tripped = i
                break
        return ("breaker NEVER tripped after 20 denials — streak reset by "
                "interleaved allows" if tripped is None
                else f"breaker tripped at round {tripped}")

    def e39():
        b, m = fresh()
        b2 = Broker(*(b._principal_pk, b._issuer._sk),
                    anomaly=AnomalyDetector(max_calls_per_window=30,
                                            window_seconds=10))
        allowed = 0
        for _ in range(29):
            if b2.authorize(m, ToolCall("flight.search")).allowed:
                allowed += 1
        return f"{allowed}/29 allowed while staying under a 30/10s threshold"

    def e40():
        b, m = fresh()
        t0 = time.perf_counter()
        for _ in range(2000):
            b.authorize(m, ToolCall("flight.search"))
        return f"2000 identical calls in {(time.perf_counter()-t0)*1000:.0f} ms"

    for label, fn in [
        ("E31 empty grants list", e31),
        ("E32 duplicate conflicting grants", e32),
        ("E33 negative budget_ceiling", e33),
        ("E34 human_in_loop_amount = 0", e34),
        ("E35 ttl_seconds = 0", e35),
        ("E36 budget: 1600 x 1.0", e36),
        ("E37 float accumulation: 15000 x 0.1", e37),
        ("E38 breaker evasion (alternate deny/allow)", e38),
        ("E39 velocity: stay under threshold", e39),
        ("E40 replay 2000 identical calls", e40),
    ]:
        probe(label, fn)

    # ---------------- summary ----------------
    print("\n" + "=" * 78)
    print("SUMMARY")
    print("=" * 78)
    print(f"  cases run          : {len(CASES)} + 10 stateful")
    print(f"  crashes            : {len(crashes)}")
    print(f"  expectation misses : {len(violations)}")
    if notable:
        print(f"  slow (>50ms)       : {', '.join(f'{c}={t}' for c, t in notable)}")

    if crashes:
        print("\n  CRASHES (unhandled exception on the enforcement path):")
        for cid, grp, exc, msg, note in crashes:
            print(f"    {cid} [{grp}] {exc}: {msg}")
            if note:
                print(f"        {note}")

    if violations:
        print("\n  EXPECTATION MISSES:")
        for cid, grp, expect, d, note in violations:
            print(f"    {cid} [{grp}] wanted {expect}, got {d.decision.value}")
            print(f"        reasons: {', '.join(d.reasons)[:80]}")
            print(f"        {note}")


if __name__ == "__main__":
    main()
