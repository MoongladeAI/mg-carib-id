# Onboarding & Key Management Guide (Human Users & AI Agents)

This guide covers safe, offline-first onboarding for **`mg-carib-id`**.

## 1. Human Developer Onboarding

### Verify Locally
```bash
cargo test
```

### Privacy & Key Hygiene Rules
- Use **synthetic test fixtures only** — never commit real national ID numbers, citizen PII, or live credentials.
- Keep verification **offline-first** with minimal data exposure; never log raw identity payloads.
- Manage production signing/verifying keys inside your OS keychain or `mg-keybroker` — generate per-device keys and revoke lost devices individually.

## 2. AI Agent Onboarding
- **Zero PII handling:** Never ingest, print, log, or transmit real identity numbers or citizen data.
- **Fail closed:** Reject expired, revoked, malformed, or unverified identity proofs without falling back to weaker checks.
- **Report exact states:** Always surface the exact verification result and failing reason cleanly.
