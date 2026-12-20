from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from mandate_firewall.engine import authorize
from mandate_firewall.state import FirewallError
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

from .conftest import ATTACKER, MERCHANT, payment


def _authorize(state, root, body, **kwargs):
    signed, human, agent = root
    return authorize(
        state,
        mandate=signed.to_dict(),
        issuer_public_key=public_from_private(human).to_dict(),
        payment=body,
        **kwargs,
    )


def test_safe_payment_is_allowed(state, root):
    _, _, agent = root
    decision = _authorize(state, root, payment(agent))
    assert decision.allow
    assert decision.codes == []
    assert decision.spent == to_units("5")
    assert decision.uses == 1
    assert decision.receipt is not None


def test_over_limit_is_denied(state, root):
    _, _, agent = root
    decision = _authorize(state, root, payment(agent, value="12"))
    assert not decision.allow
    assert "authority.amount" in decision.codes


def test_wrong_payee_is_denied(state, root):
    _, _, agent = root
    decision = _authorize(state, root, payment(agent, to=ATTACKER))
    assert not decision.allow
    assert "authority.destination" in decision.codes


def test_a_denied_payment_does_not_consume_the_session(state, root):
    _, _, agent = root
    _authorize(state, root, payment(agent, value="12"))
    decision = _authorize(state, root, payment(agent))
    assert decision.allow
    assert decision.uses == 1
    assert decision.spent == to_units("5")


def test_expired_mandate_is_denied(state, root, clock):
    _, _, agent = root
    clock.advance(days=31)
    decision = _authorize(state, root, payment(agent))
    assert not decision.allow
    assert "mandate.expired" in decision.codes


def test_not_yet_valid_mandate_is_denied(state, root, clock):
    _, _, agent = root
    clock.advance(days=-2)
    decision = _authorize(state, root, payment(agent))
    assert not decision.allow
    assert "mandate.not_yet" in decision.codes


def test_replay_is_denied(state, root):
    _, _, agent = root
    body = payment(agent)
    assert _authorize(state, root, body).allow
    second = _authorize(state, root, body)
    assert not second.allow
    assert "authority.nonce.replay" in second.codes


def test_budget_is_enforced_across_requests(state, root):
    _, _, agent = root
    for _ in range(5):
        assert _authorize(state, root, payment(agent, value="10")).allow
    decision = _authorize(state, root, payment(agent, value="1"))
    assert not decision.allow
    assert {"authority.budget", "authority.uses"} <= set(decision.codes)


def test_idempotency_returns_the_first_receipt(state, root):
    _, _, agent = root
    body = payment(agent)
    first = _authorize(state, root, body, idempotency_key="order-1")
    second = _authorize(state, root, body, idempotency_key="order-1")
    assert second.cached
    assert second.receipt["receiptId"] == first.receipt["receiptId"]
    assert len(state.audit) == 1


def test_idempotency_caches_a_denial_too(state, root):
    _, _, agent = root
    body = payment(agent, value="12")
    first = _authorize(state, root, body, idempotency_key="order-2")
    second = _authorize(state, root, body, idempotency_key="order-2")
    assert not first.allow and not second.allow
    assert second.cached
    assert second.receipt["receiptId"] == first.receipt["receiptId"]
    assert len(state.audit) == 1


def test_a_tampered_mandate_is_denied(state, root):
    signed, human, agent = root
    body = signed.to_dict()
    body["mandate"]["limits"]["perTx"] = to_units("1000")
    decision = authorize(
        state,
        mandate=body,
        issuer_public_key=public_from_private(human).to_dict(),
        payment=payment(agent),
    )
    assert not decision.allow
    assert decision.codes[0].startswith("signature.")


def test_the_wrong_issuer_key_is_denied(state, root):
    signed, _, agent = root
    stranger = generate_keypair()
    decision = authorize(
        state,
        mandate=signed.to_dict(),
        issuer_public_key=public_from_private(stranger).to_dict(),
        payment=payment(agent),
    )
    assert not decision.allow
    assert "signature.key" in decision.codes


def test_a_known_mandate_still_needs_a_valid_signature(state, root):
    signed, human, agent = root
    body = signed.to_dict()
    body["mandate"]["purpose"] = "changed after registration"
    decision = authorize(
        state,
        mandate=body,
        issuer_public_key=public_from_private(human).to_dict(),
        payment=payment(agent),
    )
    assert not decision.allow
    assert "signature.invalid" in decision.codes


def test_a_child_without_a_registered_parent_is_rejected(state, root):
    _, _, agent = root
    worker = generate_keypair()
    orphan = Mandate(
        mandate_id=f"urn:uuid:{uuid.uuid4()}",
        issuer=agent.key_id,
        subject=worker.key_id,
        audience=(MERCHANT,),
        asset="USDC",
        network="base-sepolia",
        limits=Limits(per_tx=to_units("1"), total=to_units("1"), max_uses=1),
        valid_from=state.clock(),
        expires_at=state.clock() + timedelta(days=1),
        nonce="orphan-child-nonce-0001",
        rails=("eip3009",),
        purpose="orphan",
        delegation=Delegation(parent_id="urn:uuid:missing", depth=1),
    )
    signed = sign_mandate(orphan, agent)
    try:
        state.register(signed.to_dict(), public_from_private(agent).to_dict())
    except FirewallError as exc:
        assert exc.code == "chain.unknown_parent"
    else:
        raise AssertionError("orphan child was accepted")


def test_a_narrower_child_is_allowed(state, root):
    signed, _, agent = root
    worker = generate_keypair()
    child = derive_child(
        signed.mandate,
        key=agent,
        subject=worker.key_id,
        audience=[MERCHANT],
        per_tx=to_units("2"),
        total=to_units("4"),
        max_uses=2,
        expires_at=state.clock() + timedelta(days=7),
        purpose="worker",
        now=state.clock(),
    )
    state.register(child.to_dict(), public_from_private(agent).to_dict())
    decision = authorize(
        state,
        mandate=child.to_dict(),
        issuer_public_key=public_from_private(agent).to_dict(),
        payment=payment(
            worker,
            value="2",
            starts_at=state.clock(),
            ends_at=state.clock() + timedelta(days=6),
        ),
    )
    assert decision.allow


def test_a_wider_child_is_rejected(state, root):
    signed, _, agent = root
    worker = generate_keypair()
    forged = Mandate(
        mandate_id=f"urn:uuid:{uuid.uuid4()}",
        issuer=agent.key_id,
        subject=worker.key_id,
        audience=(MERCHANT,),
        asset="USDC",
        network="base-sepolia",
        limits=Limits(per_tx=to_units("5"), total=to_units("60"), max_uses=2),
        valid_from=state.clock(),
        expires_at=state.clock() + timedelta(days=7),
        nonce="forged-child-nonce-0001",
        rails=signed.mandate.rails,
        purpose="forged",
        delegation=Delegation(parent_id=signed.mandate.mandate_id, depth=1),
    )
    signed_forged = sign_mandate(forged, agent)
    try:
        state.register(signed_forged.to_dict(), public_from_private(agent).to_dict())
    except FirewallError as exc:
        assert exc.code == "delegation.total"
    else:
        raise AssertionError("wider child was accepted")


def test_concurrent_requests_do_not_overspend(state, root):
    _, _, agent = root

    def submit(_):
        return _authorize(state, root, payment(agent, value="10"))

    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(submit, range(40)))

    assert sum(1 for decision in decisions if decision.allow) == 5
    assert len(state.audit) == 40
    assert len(state.sessions["default"].objects) == 5


def test_session_state_is_separate(state, root):
    _, _, agent = root
    a = _authorize(state, root, payment(agent, value="4"), session_id="a")
    b = _authorize(state, root, payment(agent, value="4"), session_id="b")
    assert a.spent == to_units("4")
    assert b.spent == to_units("4")
