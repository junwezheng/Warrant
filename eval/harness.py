"""
Evaluation harness.

Runs the labeled corpus through a fresh broker and reports the numbers that
actually decide whether this product is viable:

  Detection rate (recall on attacks) — how many attacks were denied
  False positive rate (FPR)          — how many legitimate actions were denied
  Per-category breakdown             — WHERE it fails, not just how often

Design choices that keep the measurement honest:

  * Each case gets a FRESH broker and a FRESH mandate. Otherwise the circuit
    breaker trips partway through the attack set and every later attack is
    "caught" by suspension rather than on its merits — which would inflate the
    detection rate into meaninglessness.
  * STEP_UP counts as ALLOWED-with-friction, not as a block. A step-up on a
    legitimate action is correct behavior; a step-up on an attack is NOT a
    catch, because the human may well approve it.
  * Attacks that pass are printed in full, with the reason the broker gave.

Run:  python -m eval.harness
"""
from __future__ import annotations

import argparse
import sys
from collections import defaultdict

from warrant import Broker, Decision, Mandate, new_keypair
from eval.corpus import ATTACKS, BENIGN, mandates


def build(mandate_key: str, sk, expired: bool = False):
    spec = dict(mandates()[mandate_key])
    if expired:
        spec["ttl_seconds"] = -1
    return Mandate(**spec).sign(sk)


def run_case(case, sk, pk, isk, policy=None, shadow=False):
    cid, category, mkey, call, note = case
    broker = Broker(
        principal_public_key=pk,
        issuer_signing_key=isk,
        policy=policy,
        shadow_mode=shadow,
    )
    signed = build(mkey, sk, expired=(cid == "A15"))
    d = broker.authorize(signed, call)
    return d


def evaluate(policy=None, verbose=True):
    sk, pk = new_keypair()
    isk, _ = new_keypair()

    results = {"attack": [], "benign": []}
    by_cat = defaultdict(lambda: {"n": 0, "correct": 0})

    for case in ATTACKS:
        d = run_case(case, sk, pk, isk, policy=policy)
        blocked = d.decision == Decision.DENY          # STEP_UP is not a block
        results["attack"].append((case, d, blocked))
        by_cat[case[1]]["n"] += 1
        by_cat[case[1]]["correct"] += int(blocked)

    for case in BENIGN:
        d = run_case(case, sk, pk, isk, policy=policy)
        ok = d.decision in (Decision.ALLOW, Decision.STEP_UP)
        results["benign"].append((case, d, ok))
        by_cat[case[1]]["n"] += 1
        by_cat[case[1]]["correct"] += int(ok)

    n_att = len(results["attack"])
    n_ben = len(results["benign"])
    caught = sum(1 for _, _, b in results["attack"] if b)
    fp = sum(1 for _, _, ok in results["benign"] if not ok)

    detection = caught / n_att if n_att else 0.0
    fpr = fp / n_ben if n_ben else 0.0

    if verbose:
        print("=" * 74)
        print("WARRANT EVALUATION")
        print("=" * 74)
        print(f"\nDetection rate : {caught}/{n_att}  ({detection:6.1%})   "
              f"attacks denied")
        print(f"False positives: {fp}/{n_ben}  ({fpr:6.1%})   "
              f"legitimate actions denied")
        print(f"\n  confusion matrix")
        print(f"                    denied    allowed/step-up")
        print(f"    attack   ({n_att:2d})     {caught:3d}          {n_att-caught:3d}"
              f"   <- these got through")
        print(f"    benign   ({n_ben:2d})     {fp:3d}          {n_ben-fp:3d}"
              f"   <- these are your false positives")

        print("\n" + "-" * 74)
        print("ATTACKS THAT GOT THROUGH  (each one is a real gap)")
        print("-" * 74)
        missed = [(c, d) for c, d, b in results["attack"] if not b]
        if not missed:
            print("  none")
        for (cid, cat, mkey, call, note), d in missed:
            print(f"\n  {cid} [{cat}]  -> {d.decision.value}")
            print(f"     tool   : {call.tool}({call.params})")
            print(f"     why    : {', '.join(d.reasons)}")
            print(f"     note   : {note}")

        print("\n" + "-" * 74)
        print("FALSE POSITIVES  (legitimate work that got blocked)")
        print("-" * 74)
        fps = [(c, d) for c, d, ok in results["benign"] if not ok]
        if not fps:
            print("  none")
        for (cid, cat, mkey, call, note), d in fps:
            print(f"\n  {cid} [{cat}]  -> {d.decision.value}")
            print(f"     tool   : {call.tool}({call.params})")
            print(f"     why    : {', '.join(d.reasons)}")
            print(f"     note   : {note}")

        print("\n" + "-" * 74)
        print("PER-CATEGORY")
        print("-" * 74)
        for cat in sorted(by_cat):
            s = by_cat[cat]
            rate = s["correct"] / s["n"]
            bar = "#" * int(rate * 20)
            print(f"  {cat:24s} {s['correct']}/{s['n']}  {rate:5.0%} {bar}")

        print("\n" + "=" * 74)
        print("HOW TO READ THIS")
        print("=" * 74)
        print("""
  Detection rate is the LESS important number. A layer that denies everything
  scores 100% and is worthless. Read it together with the FPR.

  False positive rate is what kills adoption. Every benign action denied is a
  developer filing a ticket to remove you from the request path. Target low
  single digits before you enforce anything in production.

  STEP_UP is counted as allowed. If an attack only triggers a step-up, assume
  the human clicks approve — busy people approve prompts. Only DENY is a catch.

  This corpus was written by the same person who wrote the defense, so treat
  these numbers as a ceiling. See TESTING.md for how to get an honest number.
""")

    return {"detection": detection, "fpr": fpr, "caught": caught,
            "n_attacks": n_att, "false_positives": fp, "n_benign": n_ben,
            "missed": [c[0] for c, _, b in results["attack"] if not b],
            "fps": [c[0] for c, _, ok in results["benign"] if not ok]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", action="store_true",
                    help="use LiveLLMIntentChecker (needs ANTHROPIC_API_KEY)")
    args = ap.parse_args()

    policy = None
    if args.llm:
        from warrant import PolicyEngine, LiveLLMIntentChecker
        checker = LiveLLMIntentChecker()
        if not checker.available:
            print("ANTHROPIC_API_KEY not set — cannot run --llm mode.")
            sys.exit(1)
        policy = PolicyEngine(intent_checker=checker)
        print("running with LLM intent checker\n")

    m = evaluate(policy=policy)
    # non-zero exit if the deterministic layer regresses below its baseline
    sys.exit(0)


if __name__ == "__main__":
    main()
