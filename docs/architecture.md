# Architecture

## Context

```
                       signed mandate + issuer public key
human / policy engine ─────────────────────────────────┐
                                                       │
agent ── draft payment object ──▶ mandate-firewall ◀───┘
                                        │
                                        ├─ mandate-spec: verify signature,
                                        │  semantic checks, narrowing
                                        ├─ authority-closure: effects,
                                        │  containment, ledger rules
                                        │
                                        ▼
                               allow / deny + receipt
                                        │
agent signs the payment ◀───────────────┘
                                        │
                                        ▼
                              x402 / EIP-3009 / Permit2
```

The firewall does not sit in the settlement path. It decides before the agent
signs, and the rail does its own verification afterwards. A deny means the
agent never produces a signature.

## Components

| Module | Responsibility |
|---|---|
| `state.py` | Registered mandates and keys, sessions, audit log, idempotency, the lock |
| `engine.py` | The ordered decision path and session ledger |
| `receipts.py` | Canonical receipt body, Ed25519 signing, verification |
| `scenarios.py` | Ten scripted attacks used by the demo and the tests |
| `app.py` | FastAPI routes and the dashboard |
| `cli.py` | `serve`, `demo`, `scenarios`, `verify-receipt` |
| `bench.py` | End-to-end throughput for one decision |

The two external dependencies are deliberate:

- `mandate-spec` owns the mandate format and its signature. The firewall never
  parses a mandate body itself.
- `authority-closure` owns the mapping from payment object to effects and the
  containment rules. The firewall never decides what a Permit2 permit binds.

The firewall adds only what a stateless library cannot: memory.

## Registering a mandate

`POST /v1/mandates` and the first `authorize` call with an unseen mandate both
go through `FirewallState.register`:

1. Parse the signed envelope and the issuer's public key.
2. Verify the Ed25519 signature over the canonical mandate body.
3. Check that the body's `issuer` equals the key ID.
4. Run `mandate_spec.check`, keeping only errors.
5. If the mandate has a `delegation` block:
   - the parent must already be registered,
   - `check_narrowing(parent, child)` must pass.
6. Store the signed body and the public key.

Step 5 checks one hop. That is enough because registration is the only entry
point and every parent passed the same check when it was registered. A chain
imported from another process, where intermediate parents might be missing,
would need a full walk to the root. The code does not pretend to support that.

Registering the same mandate twice is idempotent. The stored body wins; a
caller cannot replace a registered mandate by presenting a different body under
the same ID. A known mandate still has to arrive with a valid signature.

## Deciding on a payment

`authorize` holds the state lock for the whole path:

1. If an idempotency key is present and known, return the stored decision with
   `cached: true`. No new audit entry, no new receipt.
2. Resolve or register the mandate. Registration failures become deny
   decisions with the registration code, not exceptions.
3. Check `is_active(mandate, now)`. Too early is `mandate.not_yet`, too late is
   `mandate.expired`.
4. Parse the payment object. A `ParseError` becomes a deny with its code.
5. Compute the closure with `effects_for`.
6. Run `check_object(obj, view)`. This is the per-object containment check.
7. If that is clean, run the incremental session checks:
   - `session.spent + exposure > mandate.total` → `authority.budget`
   - `session.uses + 1 > mandate.max_uses` → `authority.uses`
   - any nonce already in `session.nonces`, or repeated inside the object →
     `authority.nonce.replay`
8. On allow, append the object to the session and add its exposure and nonces.
9. Write the audit entry and sign the receipt.

The session is keyed by `sessionId`, which the caller supplies. It is a
spending context, not an authenticated identity. Two callers that choose the
same ID share a budget.

### Why the ledger is incremental

`authority-closure.check_batch` re-checks every object in a list. That is the
right shape for a stateless scan and the wrong shape for a live session: it is
O(n) per request and O(n²) over a session.

The firewall keeps `spent` and a nonce set on the session and applies the same
three rules in O(1). `test_concurrent_requests_do_not_overspend` and the
scenario tests pin the behavior to the same codes.

## State

```python
FirewallState:
  mandates:    mandate_id -> SignedMandate
  keys:        key_id -> PublicKeyFile
  sessions:    session_id -> Session(objects, spent, nonces)
  audit:       list of decision records
  idempotency: key -> Decision
  firewall_key: Ed25519 key for receipts
  lock:        RLock
```

Everything is in memory. There is no database, no persistence, and no
cross-process coordination. Restarting the process clears every mandate,
session, and receipt key.

The lock is reentrant because `authorize` holds it while calling
`get_or_register`, which can call `register`. It serializes decisions in one
process. It is not a distributed lock, and it does not make the audit log
durable.

## Receipts

```json
{
  "receiptId": "rcpt_...",
  "issuedAt": "2026-12-22T15:40:38.998458+00:00",
  "mandateId": "urn:uuid:...",
  "subject": "ed25519:...",
  "sessionId": "checkout-42",
  "decision": "deny",
  "codes": ["authority.mismatch", "authority.destination"],
  "paymentHash": "sha256:...",
  "sequence": 1,
  "signature": { "alg": "Ed25519", "keyId": "ed25519:...", "value": "..." }
}
```

`paymentHash` is SHA-256 over the canonical payment object. `sequence` is the
audit position at signing time. The signature covers everything except the
`signature` field itself.

What a receipt proves:

- this firewall key signed this body,
- the body names this payment hash and this decision,
- the decision was made at this point in this process's audit sequence.

What it does not prove:

- that the payment settled,
- that the mandate was live at settlement time (only at decision time),
- that the audit log is complete (an in-memory log can be truncated).

For a real audit trail, load a long-lived key, persist the audit entries before
returning, and publish the public key somewhere verifiers can find it.

## Failure behavior

| Failure | Result |
|---|---|
| Mandate signature invalid | Deny, `signature.*` |
| Mandate issuer key mismatch | Deny, `signature.key` |
| Unknown delegation parent | Deny, `chain.unknown_parent` |
| Mandate not yet valid / expired | Deny, `mandate.not_yet` / `mandate.expired` |
| Payment object unparseable | Deny, `object.*` |
| Effect outside the mandate | Deny, `authority.*` |
| Session budget, uses, or nonce | Deny, `authority.budget` / `.uses` / `.nonce.replay` |
| Malformed HTTP body | 400 from FastAPI, no audit entry |

The gate fails closed on every decision path. A bug that raises an unexpected
exception produces a 500 and no decision, which is also a refusal to allow.

## Deployment notes

If this were more than a reference implementation:

- **Key management.** Load the receipt key from a secret store. Rotate it with
  an overlap window and publish the key ID in every receipt.
- **Persistence.** Write the audit entry and the session mutation in one
  transaction before returning. Otherwise a crash can allow a replay after
  restart, because the nonce set is gone.
- **Transport auth.** Terminate TLS and require a caller identity in front of
  the API. The firewall currently trusts `sessionId`.
- **Rate limiting.** An unauthenticated caller can grow the audit log without
  bound.
- **Full chain walk.** If mandates can arrive out of order, replace the
  immediate-parent check with a walk to a trusted root.
- **Settlement feedback.** A receipt says the gate allowed the object. It does
  not say the rail accepted it. Reconciliation needs a second feed.

## Why two repositories

`authority-closure` is useful without the firewall: it is a library and a
corpus for asking what an object authorizes. `mandate-spec` is useful without
either: it is a format and a validator.

The firewall is the composition. Keeping it separate means the closure rules
can be tested against fixtures without HTTP, clocks, or state, and the
firewall's ledger can be tested without re-testing EIP-3009 parsing.
