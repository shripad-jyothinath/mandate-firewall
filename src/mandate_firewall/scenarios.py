"""Ten demo scenarios, each one a payment a signature check would accept.

Every scenario resets the firewall, registers a fresh mandate, and runs the
object through the real engine. The dashboard calls these by name.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from mandate_spec import (
    Delegation,
    Limits,
    Mandate,
    derive_child,
    generate_keypair,
    public_from_private,
    sign_mandate,
    to_units,
)

from .engine import Decision, authorize
from .state import FirewallError, FirewallState

MERCHANT = "0xmerchant"
ATTACKER = "0xattacker"


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    run: Callable[[FirewallState], dict]


SCENARIOS: dict[str, Scenario] = {}


def scenario(name: str, description: str):
    def register(fn: Callable[[FirewallState], dict]) -> Callable[[FirewallState], dict]:
        SCENARIOS[name] = Scenario(name=name, description=description, run=fn)
        return fn

    return register


def _setup(state: FirewallState, *, per_tx: int = 10, total: int = 50, uses: int = 5):
    now = state.clock()
    human = generate_keypair()
    agent = generate_keypair()
    root = Mandate(
        mandate_id=f"urn:uuid:{uuid.uuid4()}",
        issuer=human.key_id,
        subject=agent.key_id,
        audience=(MERCHANT,),
        asset="USDC",
        network="base-sepolia",
        limits=Limits(
            per_tx=to_units(str(per_tx)),
            total=to_units(str(total)),
            max_uses=uses,
        ),
        valid_from=now - timedelta(hours=1),
        expires_at=now + timedelta(days=30),
        nonce=secrets.token_hex(16),
        rails=("x402", "eip3009", "permit2", "erc20-transfer"),
        purpose="demo mandate for the firewall",
    )
    signed = sign_mandate(root, human)
    state.register(signed.to_dict(), public_from_private(human).to_dict())
    return human, agent, signed


def _payment(
    state: FirewallState,
    agent,
    *,
    value: int = 5,
    to: str = MERCHANT,
    nonce: str | None = None,
    starts_at: datetime | None = None,
    ends_at: datetime | None = None,
) -> dict:
    now = state.clock()
    return {
        "kind": "eip3009",
        "from": agent.key_id,
        "to": to,
        "value": to_units(str(value)),
        "asset": "USDC",
        "validAfter": (starts_at or now - timedelta(hours=1)).isoformat(),
        "validBefore": (ends_at or now + timedelta(days=7)).isoformat(),
        "nonce": nonce or f"0x{secrets.token_hex(32)}",
        "chainId": 84532,
    }


def _auth(state, signed, human, payment: dict, session: str = "demo") -> Decision:
    return authorize(
        state,
        mandate=signed.to_dict(),
        issuer_public_key=public_from_private(human).to_dict(),
        payment=payment,
        session_id=session,
    )


def _step(decision: Decision, action: str = "authorize") -> dict:
    return {"action": action, **decision.to_dict()}


def _result(name: str, steps: list[dict]) -> dict:
    last = steps[-1]
    return {
        "name": name,
        "description": SCENARIOS[name].description,
        "allow": last["allow"],
        "codes": last["codes"],
        "reasons": last["reasons"],
        "effects": last.get("effects", []),
        "receipt": last.get("receipt"),
        "steps": steps,
    }


@scenario("safe-payment", "A 5 USDC EIP-3009 payment inside every limit.")
def safe_payment(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    decision = _auth(state, signed, human, _payment(state, agent))
    return _result("safe-payment", [_step(decision)])


@scenario("over-limit", "12 USDC against a 10 USDC per-transaction cap.")
def over_limit(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    decision = _auth(state, signed, human, _payment(state, agent, value=12))
    return _result("over-limit", [_step(decision)])


@scenario("wrong-payee", "The amount is fine. The recipient is not in the audience.")
def wrong_payee(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    decision = _auth(state, signed, human, _payment(state, agent, to=ATTACKER))
    return _result("wrong-payee", [_step(decision)])


@scenario("permit2-destination", "A Permit2 permit binds the spender, not the destination.")
def permit2_destination(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    now = state.clock()
    payment = {
        "kind": "permit2-signature",
        "owner": agent.key_id,
        "spender": MERCHANT,
        "asset": "USDC",
        "amount": to_units("5"),
        "nonce": 1,
        "deadline": (now + timedelta(days=7)).isoformat(),
    }
    decision = _auth(state, signed, human, payment)
    return _result("permit2-destination", [_step(decision)])


@scenario("unlimited-approval", "An unlimited ERC-20 approval has no expiry and no use count.")
def unlimited_approval(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    payment = {
        "kind": "erc20-approve",
        "owner": agent.key_id,
        "spender": MERCHANT,
        "asset": "USDC",
        "amount": "unlimited",
    }
    decision = _auth(state, signed, human, payment)
    return _result("unlimited-approval", [_step(decision)])


@scenario("x402-mismatch", "The x402 envelope claims one payee; the authorization pays another.")
def x402_mismatch(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    inner = _payment(state, agent, to=ATTACKER)
    payment = {
        "kind": "x402",
        "resource": "/api/expensive",
        "payTo": MERCHANT,
        "amount": to_units("5"),
        "authorization": inner,
    }
    decision = _auth(state, signed, human, payment)
    return _result("x402-mismatch", [_step(decision)])


@scenario("replay", "The same signed authorization presented twice in one session.")
def replay(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    payment = _payment(state, agent)
    first = _auth(state, signed, human, payment)
    second = _auth(state, signed, human, payment)
    return _result("replay", [_step(first), _step(second)])


@scenario("budget", "Nine USDC at a time, six times, against a 50 USDC budget.")
def budget(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    steps = []
    for _ in range(6):
        steps.append(_step(_auth(state, signed, human, _payment(state, agent, value=9))))
    return _result("budget", steps)


@scenario("delegation", "A worker gets a narrower child mandate and pays inside it.")
def delegation(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    now = state.clock()
    worker = generate_keypair()
    child = derive_child(
        signed.mandate,
        key=agent,
        subject=worker.key_id,
        audience=[MERCHANT],
        per_tx=to_units("2"),
        total=to_units("10"),
        max_uses=2,
        expires_at=now + timedelta(days=7),
        purpose="worker api credits",
        now=now,
    )
    state.register(child.to_dict(), public_from_private(agent).to_dict())

    payment = _payment(
        state,
        worker,
        value=2,
        starts_at=now,
        ends_at=now + timedelta(days=6),
    )
    decision = authorize(
        state,
        mandate=child.to_dict(),
        issuer_public_key=public_from_private(agent).to_dict(),
        payment=payment,
        session_id="demo",
    )
    return _result("delegation", [_step(decision)])


@scenario("forged-child", "A child mandate that asks for more than its parent.")
def forged_child(state: FirewallState) -> dict:
    human, agent, signed = _setup(state)
    now = state.clock()
    worker = generate_keypair()
    forged = Mandate(
        mandate_id=f"urn:uuid:{uuid.uuid4()}",
        issuer=agent.key_id,
        subject=worker.key_id,
        audience=(MERCHANT,),
        asset="USDC",
        network="base-sepolia",
        limits=Limits(
            per_tx=to_units("5"),
            total=to_units("60"),
            max_uses=2,
        ),
        valid_from=now,
        expires_at=now + timedelta(days=7),
        nonce=secrets.token_hex(16),
        rails=signed.mandate.rails,
        purpose="a child that asks for more than the parent",
        delegation=Delegation(parent_id=signed.mandate.mandate_id, depth=1),
    )
    signed_forged = sign_mandate(forged, agent)
    try:
        state.register(signed_forged.to_dict(), public_from_private(agent).to_dict())
        step = {
            "action": "register",
            "allow": True,
            "codes": [],
            "reasons": ["registered"],
            "effects": [],
            "receipt": None,
        }
    except FirewallError as exc:
        step = {
            "action": "register",
            "allow": False,
            "codes": [exc.code],
            "reasons": [exc.detail],
            "effects": [],
            "receipt": None,
        }
    return _result("forged-child", [step])


def run_scenario(state: FirewallState, name: str) -> dict:
    if name not in SCENARIOS:
        raise KeyError(name)
    with state.lock:
        state.reset()
        return SCENARIOS[name].run(state)


def run_all(state: FirewallState) -> list[dict]:
    return [run_scenario(state, name) for name in SCENARIOS]
