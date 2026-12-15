"""End-to-end throughput for one authorize() call.

    python -m mandate_firewall.bench [iterations]

Each iteration verifies an Ed25519 mandate signature, parses the payment,
computes its closure, checks containment and the session ledger, writes an
audit entry, and signs a receipt. The number is the whole decision path, not a
micro-benchmark of one function.
"""

from __future__ import annotations

import secrets
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

from mandate_spec import (
    Limits,
    Mandate,
    generate_keypair,
    public_from_private,
    sign_mandate,
    to_units,
)

from .engine import authorize
from .state import FirewallState

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def _fixture(iterations: int):
    state = FirewallState(clock=lambda: NOW)
    human = generate_keypair()
    agent = generate_keypair()
    mandate = Mandate(
        mandate_id=f"urn:uuid:{uuid.uuid4()}",
        issuer=human.key_id,
        subject=agent.key_id,
        audience=("0xmerchant",),
        asset="USDC",
        network="base-sepolia",
        limits=Limits(
            per_tx=to_units("10"),
            total=to_units("1000000"),
            max_uses=iterations + 100,
        ),
        valid_from=NOW - timedelta(hours=1),
        expires_at=NOW + timedelta(days=30),
        nonce=secrets.token_hex(16),
        rails=("eip3009",),
        purpose="benchmark",
    )
    signed = sign_mandate(mandate, human)
    state.register(signed.to_dict(), public_from_private(human).to_dict())

    payment = {
        "kind": "eip3009",
        "from": agent.key_id,
        "to": "0xmerchant",
        "value": 1_000,
        "asset": "USDC",
        "validAfter": NOW.isoformat(),
        "validBefore": (NOW + timedelta(days=1)).isoformat(),
        "nonce": "0x0",
        "chainId": 84532,
    }
    return state, signed, public_from_private(human).to_dict(), payment


def run(iterations: int = 5_000) -> dict:
    state, signed, public, payment = _fixture(iterations)

    for i in range(50):
        body = {**payment, "nonce": f"0x{10**9 + i:064x}"}
        assert authorize(
            state,
            mandate=signed.to_dict(),
            issuer_public_key=public,
            payment=body,
        ).allow

    started = time.perf_counter()
    for i in range(iterations):
        body = {**payment, "nonce": f"0x{i:064x}"}
        decision = authorize(
            state,
            mandate=signed.to_dict(),
            issuer_public_key=public,
            payment=body,
        )
        if not decision.allow:
            raise RuntimeError(f"iteration {i} was denied: {decision.codes}")
    elapsed = time.perf_counter() - started

    return {
        "iterations": iterations,
        "seconds": elapsed,
        "per_second": iterations / elapsed,
        "milliseconds": elapsed / iterations * 1_000,
        "audit": len(state.audit),
    }


def main() -> int:
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 5_000
    result = run(iterations)
    print(
        f"{result['iterations']:,} decisions in {result['seconds']:.3f}s  "
        f"({result['per_second']:,.0f}/s, {result['milliseconds']:.2f} ms each, "
        f"{result['audit']:,} audit entries)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
