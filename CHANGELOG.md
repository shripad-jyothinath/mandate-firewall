# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-22

### Added

- Decision engine: mandate registration, liveness, closure, containment,
  session budget, use count, and nonce replay.
- Ed25519 receipts for allows and denials, with a verifier CLI.
- FastAPI service and a no-build dashboard with ten runnable scenarios.
- Idempotency keys, cached for both allows and denials.
- Incremental session ledger, serialized by a reentrant lock.
- End-to-end throughput benchmark.
- 40 tests covering the engine, receipts, scenarios, API, and concurrent
  spending.

### Known gaps

- State is in memory; there is no persistence or distributed lock.
- Nonces are scoped to a session, not globally.
- No chain reads, settlement reconciliation, or calldata analysis.
- The HTTP API has no transport authentication.
