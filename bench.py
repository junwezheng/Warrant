"""
Latency benchmark for the broker's inline overhead.

Validation test #4 from the plan: the added latency at the tool-call boundary
must stay under the threshold agent developers tolerate (~100-200ms). This
measures the deterministic broker path (no model call). When you wire in the
LLMIntentChecker, re-run this to see the real inline cost.

Run:  python bench.py
"""
import statistics
import time

from warrant import AnomalyDetector, Broker, Grant, Mandate, ToolCall, new_keypair


def _run(n: int, broker, signed, call, verify=True):
    samples = []
    for i in range(n):
        t0 = time.perf_counter()
        d = broker.authorize(signed, call)
        samples.append((time.perf_counter() - t0) * 1000.0)
        if verify:
            assert d.allowed, f"bench call {i} unexpectedly {d.decision}: {d.reasons}"
    samples.sort()
    return samples


def _report(label, samples):
    def pct(p): return samples[int(p / 100 * (len(samples) - 1))]
    print(f"{label}")
    print(f"  p50 : {pct(50):.3f} ms   p95 : {pct(95):.3f} ms   "
          f"p99 : {pct(99):.3f} ms   max : {samples[-1]:.3f} ms   "
          f"mean: {statistics.mean(samples):.3f} ms")


def main(n: int = 20000):
    sk, pk = new_keypair()
    isk, _ = new_keypair()

    def mk_signed():
        return Mandate(
            principal="maya@acme.com", agent_id="agent-01",
            task="Book a flight and expense it",
            grants=[Grant("payment.charge", constraints={
                "max_amount": 1500, "merchant_categories": ["airline"]})],
            budget_ceiling=10_000_000_000, currency="SGD",
            audience_allowlist=["checkout.airline.com"], ttl_seconds=3600,
        ).sign(sk)

    # a detector loose enough that the benchmark loop never trips it —
    # every sample is the FULL allow path (scan + policy + token + audit)
    loose = AnomalyDetector(max_calls_per_window=10**9, window_seconds=1)
    call = ToolCall("payment.charge", {
        "amount": 1, "merchant": "checkout.airline.com",
        "merchant_category": "airline"})

    print(f"broker inline overhead over {n:,} authorizations "
          f"(full ALLOW path: DLP scan + policy + token mint + HMAC audit)\n")

    # steady state: same mandate, signature verified once then cached.
    # this is the realistic per-task profile (one task = one mandate,
    # many tool calls).
    b = Broker(pk, isk, anomaly=loose, audit_key=b"bench-key")
    signed = mk_signed()
    _report("steady state (sig cached — the per-call cost within a task):",
            _run(n, b, signed, call))

    # cold path: fresh mandate every call, so Ed25519 verify runs each time.
    # this is the worst case (every call is a brand-new task).
    b2 = Broker(pk, isk, anomaly=loose, audit_key=b"bench-key")
    cold = []
    for _ in range(2000):
        s = mk_signed()
        t0 = time.perf_counter()
        d = b2.authorize(s, call)
        cold.append((time.perf_counter() - t0) * 1000.0)
        assert d.allowed
    cold.sort()
    _report("\ncold path (fresh mandate each call — includes Ed25519 verify):",
            cold)


if __name__ == "__main__":
    main()
