# AGENTS.md — `mg-carib-id`

Operational instructions for AI coding and verification agents working in this repository.

## Key Docs
- Overview: `README.md`
- Onboarding & Privacy Rules: `docs/ONBOARDING.md`
- Security Policy: `SECURITY.md`
- Contribution Rules: `CONTRIBUTING.md`

## Build & Verify
```bash
cargo test
```

## Non-Negotiable Invariants
- **Zero real PII:** Use synthetic test fixtures only. Never ingest, print, log, commit, or transmit real national ID numbers or citizen data.
- **Offline-first & fail closed:** Reject expired, revoked, malformed, or unverified identity proofs without falling back to weaker checks.
- **No raw secrets:** Do not read, print, or transmit private keys or credentials.

## Reporting & Issues
- **Security & privacy vulnerabilities:** **Never** open a public GitHub issue. Follow `SECURITY.md` (email `moongladeai@gmail.com`, subject `[SECURITY] mg-carib-id: <summary>`).
- **Bugs & enhancements:** Open a public GitHub issue at `https://github.com/MoongladeAI/mg-carib-id/issues` using synthetic examples only—never attach real citizen data or credentials.
