from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from mandate_firewall.state import FirewallState
from mandate_spec import (
    Limits,
    Mandate,
    generate_keypair,
    public_from_private,
    sign_mandate,
    to_units,
)

MERCHANT = "0xmerchant"
ATTACKER = "0xattacker"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, moment: datetime = NOW) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment

    def advance(self, **kwargs) -> None:
        self.moment = self.moment + timedelta(**kwargs)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def state(clock: Clock) -> FirewallState:
    return FirewallState(clock=clock)


@pytest.fixture
def root(state: FirewallState):
    """A signed 10/50/5 mandate for the agent, already registered."""
    now = state.clock()
    human = generate_keypair()
    agent = generate_keypair()
    mandate = Mandate(
        mandate_id=f"urn:uuid:{uuid.uuid4()}",
        issuer=human.key_id,
        subject=agent.key_id,
        audience=(MERCHANT,),
        asset="USDC",
        network="base-sepolia",
        limits=Limits(per_tx=to_units("10"), total=to_units("50"), max_uses=5),
        valid_from=now - timedelta(hours=1),
        expires_at=now + timedelta(days=30),
        nonce=secrets.token_hex(16),
        rails=("x402", "eip3009", "permit2", "erc20-transfer"),
        purpose="pytest root mandate",
    )
    signed = sign_mandate(mandate, human)
    state.register(signed.to_dict(), public_from_private(human).to_dict())
    return signed, human, agent


def payment(
    agent,
    *,
    value: str = "5",
    to: str = MERCHANT,
    starts_at: datetime = NOW - timedelta(hours=1),
    ends_at: datetime = NOW + timedelta(days=7),
    nonce: str | None = None,
) -> dict:
    return {
        "kind": "eip3009",
        "from": agent.key_id,
        "to": to,
        "value": to_units(value),
        "asset": "USDC",
        "validAfter": starts_at.isoformat(),
        "validBefore": ends_at.isoformat(),
        "nonce": nonce or f"0x{secrets.token_hex(32)}",
        "chainId": 84532,
    }
