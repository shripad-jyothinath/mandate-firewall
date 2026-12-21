# Threat model

## Assets

1. **Funds in the agent's wallet.** The primary asset. The firewall exists to
   stop an agent from signing a payment the mandate does not cover.
2. **Authority of the mandate issuer.** A delegated child must never become
   wider than its parent.
3. **Integrity of the decision record.** A receipt should mean the gate made
   that call about that payment at that time.
4. **Availability of the gate.** A payment system that cannot decide is a
   payment system that cannot spend.

## Attacker capabilities considered

| Capability | Example |
|---|---|
| Control the agent | Prompt injection, a compromised runtime, a malicious plugin |
| Control the merchant or resource | A server that returns a price different from the authorization it asks for |
| Observe and replay traffic | Re-presenting a signed authorization in a new session or after a restart |
| Hold a valid mandate | An agent with a legitimate but limited mandate trying to exceed it |
| Present a forged delegation | A child mandate that claims a parent it does not narrow |
| Choose the session ID | Sharing or guessing a session to consume another agent's budget |

Out of scope: an attacker who can read the firewall's private key, modify its
process memory, or replace its code. That is game over for any in-process gate.

## What the firewall stops

Each row is a scenario in `scenarios.py` and a test in `tests/test_scenarios.py`.

| Attack | Control | Code |
|---|---|---|
| Pay more than the per-transaction cap | Containment on each effect | `authority.amount` |
| Pay an address outside the audience | Destination containment | `authority.destination` |
| Spend from another account | Source containment | `authority.source` |
| Use the wrong asset or rail | Asset and rail containment | `authority.asset`, `authority.rail` |
| Outlive the mandate | Window containment | `authority.window.start`, `authority.window.end` |
| Use a Permit2 permit to pay anyone | Closure destination is `*` | `authority.destination` |
| Leave a standing unlimited approval | Reuse and unboundedness checks | `authority.reuse`, `authority.unbounded` |
| Split a payment across a batch | Per-settlement total | `authority.total` |
| Exceed the session budget | Ledger | `authority.budget` |
| Exceed the use count | Ledger | `authority.uses` |
| Replay a nonce in a session | Nonce set | `authority.nonce.replay` |
| Claim one x402 payee, pay another | Outer/inner equality | `authority.mismatch` |
| Delegate more than the parent allows | Narrowing at registration | `delegation.*` |
| Register a child before its parent | Registration order | `chain.unknown_parent` |
| Tamper with a registered mandate | Signature check on every use | `signature.*` |

## What the firewall does not stop

**Compromised issuer key.** If the human's signing key is stolen, the attacker
can issue a wide mandate. The firewall verifies signatures, not intent.

**Collusion inside the mandate.** A merchant in the audience can charge the
full per-transaction cap on every use. The mandate allows that. Budget and use
counts bound the total, not the fairness of each charge.

**A payment that settles differently than it was approved.** The gate sees an
object, not the chain. Fee-on-transfer tokens, rebasing tokens, hooks, and
contract calls with hidden transfer paths can change what actually moves. The
closure model assumes the stated amount arrives.

**Replay across a restart.** Sessions and nonces are in memory. A process
restart forgets them, so a signed authorization that was allowed before the
restart can be presented again. Persist the ledger before production.

**Replay in a different session.** Nonces are scoped to a session. If the rail
does not enforce nonce uniqueness globally, the same authorization can be
allowed in two sessions. The mandate's `maxUses` and budget still apply per
session, not across them. This is a deliberate simplification: a real
deployment needs a global nonce set or on-chain nonce state.

**Denial of service.** Every request appends to an in-memory audit list and
every scenario call resets state. There is no rate limit and no authentication.
Expose it only behind a gateway.

**Revocation.** A mandate or an on-chain approval can be revoked after the
decision. The firewall does not read chain state, so it cannot see that.

**Settlement failure.** An allow is not a promise that the rail will accept the
payment. A receipt records the gate's decision, not the outcome.

## Assumptions

- The mandate body was signed by a key the caller trusts, and the public key
  passed to the firewall is the right one for that issuer. There is no PKI.
- Amounts are integer base units. The gate never does decimal arithmetic.
- The caller runs the gate before signing the payment. Running it after
  signing still works as a check, but the signature already exists and the
  agent may have sent it elsewhere.
- `sessionId` is chosen by the integrating system. It is a budget scope, not an
  authenticated principal.
- One process owns the state. Multiple replicas need shared storage and a
  distributed lock, neither of which is implemented.

## Residual risk ranking

1. **No persistence.** The highest-impact gap for a real deployment. A restart
   forgets nonces and budgets.
2. **No global nonce scope.** Cross-session replay depends entirely on the rail.
3. **No settlement reconciliation.** The audit log says what the gate decided,
   not what the chain did.
4. **No calldata analysis.** Contract-mediated transfers are invisible.
5. **No transport auth.** Anyone who can reach the port can spend any session's
   budget and reset the demo state.

The first three are the reason this is a reference implementation and not a
custody product. The last two are deployment concerns with standard fixes.
