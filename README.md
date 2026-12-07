# mandate-firewall

A decision point between an AI agent and a payment rail.

The firewall takes a signed mandate, the public key that verifies it, and the
payment object the agent is about to sign. It works out every effect the object
permits, checks each one against the mandate, and signs a receipt. Allows and
denials both get a receipt.

![The dashboard after an x402 payee mismatch](docs/dashboard.png)

## The question a signature check cannot answer

A signature check answers one question: did the holder of this key sign this
body? It says nothing about whether the body is allowed to move the money.

That gap is not hypothetical. The December 2026 SoK on agent-to-agent payments
([arXiv:2604.03733](https://arxiv.org/abs/2604.03733)) looked at six protocol
combinations and found that only 4 of 29 payment facts were bound across them.
The rest were unsigned, unverified, or assumed. The x402 free-riding paper
([arXiv:2605.30998](https://arxiv.org/abs/2605.30998)) shows the same shape at
the envelope level: the resource a client thinks it is paying for and the
authorization that actually moves funds can disagree.

The firewall is the stateful layer that sits above the object formats. It does
not re-implement EIP-3009 or Permit2 verification. It asks what those objects
authorize, compares that with the mandate, and remembers what the session has
already spent.

## How a decision is made

1. **Register the mandate.** Verify its Ed25519 signature, run the semantic
   checks, and if it is delegated, check that it narrows its registered parent.
2. **Check the clock.** A mandate outside its validity window is denied before
   the payment is parsed.
3. **Parse the payment object.** EIP-3009, Permit2 signature transfer, Permit2
   allowance, ERC-20 approval, x402 envelope, or a batch.
4. **Compute the closure.** The full set of effects the object permits, not the
   set it advertises. Permit2 and approvals get `destination: "*"` because the
   spender chooses the recipient at settlement.
5. **Check containment.** Source, destination, asset, rail, amount, window,
   reuse, unboundedness, and per-settlement total against the mandate.
6. **Check the ledger.** Session budget, use count, and nonce replay.
7. **Record and sign.** Append to the audit log and sign a receipt over the
   decision, the payment hash, and the sequence number.

Steps 3 to 5 are [authority-closure](https://github.com/shripad-jyothinath/authority-closure).
Steps 1 and 2 use [mandate-spec](https://github.com/shripad-jyothinath/mandate-spec).
This repo is the state and the policy around them.

## Ten scenarios

`mandate-firewall demo` runs all of these in process. The dashboard runs the
same code over HTTP.

| Scenario | What the object claims | Why it is denied |
|---|---|---|
| `safe-payment` | 5 USDC to the merchant | It is not. Every effect is inside the mandate. |
| `over-limit` | 12 USDC to the merchant | Above the 10 USDC per-transaction cap. |
| `wrong-payee` | 5 USDC to `0xattacker` | The payee is outside the mandate audience. |
| `permit2-destination` | A Permit2 permit for the merchant | The permit binds the spender, not the recipient, so the closure destination is `*`. |
| `unlimited-approval` | An unlimited ERC-20 approval | Unbounded, reusable, and it never expires. |
| `x402-mismatch` | An x402 resource that says `payTo: 0xmerchant` | The inner authorization pays `0xattacker`. |
| `replay` | The same signed authorization twice | The nonce is already in the session ledger. |
| `budget` | Six payments of 9 USDC | The sixth crosses the 50 USDC total and the five-use cap. |
| `delegation` | A worker pays from a narrower child mandate | It is not. The child is a valid narrowing. |
| `forged-child` | A child mandate asking for 60 USDC | The parent only allows 50, so registration is rejected. |

```
$ mandate-firewall demo
scenario              decision codes
safe-payment          ALLOW    -
over-limit            DENY     authority.amount
wrong-payee           DENY     authority.destination
permit2-destination   DENY     authority.destination, authority.window.start
unlimited-approval    DENY     authority.destination, authority.amount, authority.unbounded, authority.reuse, authority.window.start, authority.window.end
x402-mismatch         DENY     authority.mismatch, authority.destination
replay                DENY     authority.nonce.replay
budget                DENY     authority.budget, authority.uses
delegation            ALLOW    -
forged-child          DENY     delegation.total

10/10 scenarios behaved as expected
```

## Quickstart

Python 3.10 or newer.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"

mandate-firewall demo      # run every scenario in the terminal
mandate-firewall serve     # API and dashboard on 127.0.0.1:8403
```

Open <http://127.0.0.1:8403>. The dashboard runs the first scenario on load.
Add `?scenario=replay` to deep-link a specific one.

The two library dependencies are pinned to git tags in `pyproject.toml`:

```
mandate-spec @ git+https://github.com/shripad-jyothinath/mandate-spec@v0.1.2
authority-closure @ git+https://github.com/shripad-jyothinath/authority-closure@v0.1.1
```

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness plus mandate and audit counts |
| `POST` | `/v1/mandates` | Verify and register a mandate |
| `POST` | `/v1/authorize` | Decide on one payment object |
| `GET` | `/v1/audit?limit=50` | Recent decisions, newest first |
| `GET` | `/v1/sessions/{id}` | Spend and use count for one session |
| `GET` | `/v1/scenarios` | Demo scenario list |
| `POST` | `/v1/scenarios/{name}` | Run a scenario against the live state |
| `POST` | `/v1/reset` | Clear state (demo mode only) |

An authorize request:

```json
{
  "mandate": { "mandate": { "...": "..." }, "signature": { "...": "..." } },
  "issuerPublicKey": { "keyId": "ed25519:...", "publicKey": "..." },
  "payment": {
    "kind": "eip3009",
    "from": "ed25519:agent",
    "to": "0xmerchant",
    "value": 5000000,
    "asset": "USDC",
    "validAfter": "2026-12-01T00:00:00Z",
    "validBefore": "2026-12-20T00:00:00Z",
    "nonce": "0x...",
    "chainId": 84532
  },
  "sessionId": "checkout-42",
  "idempotencyKey": "order-9001"
}
```

A decision:

```json
{
  "allow": false,
  "codes": ["authority.destination"],
  "reasons": ["0xattacker is not in the mandate audience"],
  "mandateId": "urn:uuid:...",
  "sessionId": "checkout-42",
  "spent": "0",
  "uses": 0,
  "effects": [
    {
      "label": "eip3009",
      "kind": "transfer",
      "source": "ed25519:agent",
      "destination": "0xattacker",
      "asset": "USDC",
      "amount": "5000000",
      "startsAt": "2026-12-01T00:00:00+00:00",
      "endsAt": "2026-12-20T00:00:00+00:00",
      "reusable": false,
      "rail": "eip3009",
      "unbounded": false
    }
  ],
  "receipt": { "receiptId": "rcpt_...", "signature": { "...": "..." } },
  "cached": false
}
```

`POST /v1/authorize` returns HTTP 200 for both allow and deny. The decision is
in the body. A 400 means the request itself was malformed.

### Idempotency

Send an `idempotencyKey` and a retry returns the first decision and receipt
unchanged, with `"cached": true`. Denials are cached too. The key identifies a
request, so use a new key after changing the payment body.

## Receipts

Every decision produces one. The body is canonical JSON signed with Ed25519 by
the firewall's key:

```
receiptId, issuedAt, mandateId, subject, sessionId, decision,
codes, paymentHash, sequence
```

`paymentHash` is SHA-256 over the canonical payment object, so the receipt is
bound to the exact body the gate saw. `sequence` is the audit position.

```bash
mandate-firewall verify-receipt receipt.json --public-key firewall.pub.json
```

A receipt proves that this firewall key made this decision about this payment
at this time. It does not prove settlement. Settlement is the rail's job.

The firewall key is generated at process start and lives in memory. That is
fine for a demo and wrong for an audit trail. A deployment should load a
long-lived key and persist the audit log; see `docs/architecture.md`.

## Use it as a library

```python
from mandate_firewall import FirewallState, authorize

state = FirewallState()
state.register(signed_mandate.to_dict(), issuer_public.to_dict())

decision = authorize(
    state,
    mandate=signed_mandate.to_dict(),
    issuer_public_key=issuer_public.to_dict(),
    payment=payment,
    session_id="checkout-42",
)

if decision.allow:
    agent.sign(payment)
```

Run the gate before the agent signs. The payment object here has no signature
field because the gate is deciding whether the object is worth signing. The
rail verifies the payment signature later.

## Performance

```bash
python -m mandate_firewall.bench 5000
# 5,000 decisions in 2.029s  (2,464/s, 0.41 ms each, 5,050 audit entries)
```

One core, one process. Each decision includes an Ed25519 verification of the
mandate, parsing, closure, containment, the ledger checks, an audit append, and
an Ed25519 receipt signature. The two signature operations dominate.

The session ledger is incremental. Adding a payment is O(1), not a rescan of
every earlier object, so a session with a high `maxUses` does not degrade.

## Trust boundaries

- **No transport auth.** The server binds `127.0.0.1` by default and has no
  API keys. Put it behind your own gateway before exposing it.
- **In-memory state.** Mandates, sessions, the audit log, and the firewall key
  are lost on restart. This is a reference gate, not a ledger service.
- **One process.** Decisions are serialized by an `RLock`, which makes the
  ledger safe across threads in one process. It is not a distributed lock.
- **Immediate parent only.** A delegated mandate is checked against its
  registered parent. That is sufficient while registration is the only way in,
  because every parent was checked when it entered. Importing a chain from
  elsewhere needs a full walk.
- **No chain reads.** Balances, nonces already used on-chain, revocations, and
  settlement status are out of scope.
- **No calldata analysis.** A contract call with a hidden transfer path is not
  modeled. The closure covers the object types listed above.
- **Demo endpoints.** `/v1/scenarios` and `/v1/reset` mutate state. They are on
  by default for the dashboard and off with `create_app(demo_mode=False)`.

## Tests

```bash
pytest
```

40 tests: allow and deny paths, expiry, replay, budget, idempotency, tampered
mandates, delegation, forged children, receipt verification, the HTTP API, all
ten scenarios, and a concurrent overspend test.

## Layout

| Path | What is in it |
|---|---|
| `src/mandate_firewall/engine.py` | The decision path |
| `src/mandate_firewall/state.py` | Mandates, sessions, audit, lock |
| `src/mandate_firewall/receipts.py` | Receipt creation and verification |
| `src/mandate_firewall/scenarios.py` | The ten demo attacks |
| `src/mandate_firewall/app.py` | FastAPI routes |
| `src/mandate_firewall/static/index.html` | Dashboard, no build step |
| `src/mandate_firewall/cli.py` | `serve`, `demo`, `scenarios`, `verify-receipt` |
| `docs/architecture.md` | Request lifecycle and deployment notes |
| `docs/threat-model.md` | Assets, attacker capabilities, residual risk |

## The ladder

This is project 5 of 5:

1. [agent-wallet-101](https://github.com/shripad-jyothinath/agent-wallet-101): a wallet with static limits.
2. [x402-replay-lab](https://github.com/shripad-jyothinath/x402-replay-lab): why a signed payment needs a nonce and an expiry.
3. [mandate-spec](https://github.com/shripad-jyothinath/mandate-spec): a language for what an agent may do.
4. [authority-closure](https://github.com/shripad-jyothinath/authority-closure): what a payment object actually authorizes.
5. **mandate-firewall** (this repo): the gate that ties it together.

## License

Apache-2.0. See [LICENSE](LICENSE).
