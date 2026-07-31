# Contributing

Contributions are welcome — especially on the roadmap items in the README.

## Setup

```bash
pip install -r requirements.txt
pytest -q
```

## Guidelines

**Add a test per behavior.** This is enforcement code; an untested branch is a
bypass waiting to happen. Tests live in `tests/` and should assert on the
`Decision` *and* the reason string.

**Keep deterministic checks in front of probabilistic ones.** The layering in
`Broker.authorize()` is intentional: cheap, explainable checks run first, so
obvious denials never depend on a model being reachable. Please don't add a
model call to a path that a regex or a comparison could settle.

**Never let the model layer be load-bearing alone.** If a new check can only be
done by an LLM, it should tighten an existing decision, not become the sole
thing standing between an agent and a sensitive action.

**Fail closed on the enforcement path, fail open only where documented.** If
you add a component that can be unavailable, make the behavior explicit and
configurable — `LiveLLMIntentChecker`'s `fail_closed` flag is the pattern to
follow.

**Keep the hot path allocation-light.** This runs inline on every tool call.
Run `python bench.py` before and after anything touching `authorize()`.

## Pull requests

- One logical change per PR
- Update the README if you change behavior or add a knob
- Note any new tuning value and why you picked it
- If you add a dependency, say why it's worth it — the current runtime
  dependency count is one, and that's a feature
