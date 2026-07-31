# Security Policy

## Project maturity

Warrant is a **reference implementation**, not audited production security
software. It has not been independently reviewed. Please read the Limitations
section of the README before relying on it.

If you are evaluating it for a system that handles real money, real customer
data, or real safety decisions: treat it as a foundation to harden, not a
control to trust as-is.

## Reporting a vulnerability

Please **do not open a public issue** for anything exploitable.

Report privately via GitHub's [private vulnerability
reporting](https://github.com/junwezheng/Warrant/security/advisories/new) on
this repository. That form is the fastest route and keeps the report
confidential until a fix is ready.

Please include:

- What the issue is and where in the code
- How to reproduce it, ideally as a failing test
- What an attacker gains

I aim to acknowledge within a few days. Since this is a spare-time project,
please be patient on fixes, and let me know if you plan to disclose publicly so
we can coordinate.

## In scope

Bypasses of the enforcement path are the most interesting class of bug:

- Getting an `ALLOW` (or a valid capability token) for an action the mandate
  does not authorize
- Forging or tampering with a mandate that passes signature verification
- Replaying a spent or expired capability token
- Tampering with the audit chain such that `verify()` still returns `True`
- Escaping the circuit breaker, revocation registry, or budget accounting
- Crypto misuse in signing, verification, or the HMAC chain

## Out of scope

These are documented limitations, not vulnerabilities — though better
approaches to any of them are very welcome as pull requests:

- Bypassing the regex content scanner via encoding or chunking
- Fooling the LLM intent checker with a well-crafted plausible-looking call
- State loss on process restart, or divergence across replicas (in-memory state)
- Absence of key rotation
- Anything requiring control of the audit key, the issuer signing key, or the
  principal's private key
