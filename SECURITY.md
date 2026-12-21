# Security policy

## Reporting

Do not open a public issue for a vulnerability. Use GitHub's private
vulnerability reporting (Security → Report a vulnerability) or email the
maintainer.

A useful report includes the mandate, the payment object, the session state,
and the decision you expected. If a payment was allowed that should not have
been, the receipt is the best starting point.

## In scope

- A payment that is allowed while one of its effects is outside the mandate
- A session that exceeds its budget, use count, or nonce set
- A delegated mandate that is accepted without narrowing its parent
- A receipt that verifies after its body is changed
- An idempotency key that returns a different decision on retry
- A malformed object that crashes the gate instead of denying it

## Out of scope

- Signature verification of the payment itself. The rail does that.
- On-chain state: balances, nonces, revocations, settlement.
- Arbitrary calldata and contract-mediated transfers.
- Transport authentication and rate limiting. See docs/architecture.md.
- The demo endpoints being able to reset state. They are demo endpoints.

## Design assumptions

- The mandate body is verified before its limits are trusted.
- Amounts are integer base units.
- The caller supplies the session ID and is responsible for its meaning.
- One process owns the state; there is no distributed coordination.
- A receipt proves a decision, not a settlement.
