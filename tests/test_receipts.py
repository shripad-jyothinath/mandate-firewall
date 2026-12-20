from __future__ import annotations

import copy

import pytest

from mandate_firewall.engine import authorize
from mandate_firewall.receipts import payment_hash, verify_receipt
from mandate_spec import generate_keypair, public_from_private

from .conftest import payment


def _decision(state, root):
    signed, human, agent = root
    body = payment(agent)
    decision = authorize(
        state,
        mandate=signed.to_dict(),
        issuer_public_key=public_from_private(human).to_dict(),
        payment=body,
    )
    return decision, body


def test_receipt_verifies_with_the_firewall_key(state, root):
    decision, _ = _decision(state, root)
    verify_receipt(decision.receipt, public_from_private(state.firewall_key))


def test_receipt_records_the_decision(state, root):
    decision, body = _decision(state, root)
    receipt = decision.receipt
    assert receipt["decision"] == "allow"
    assert receipt["mandateId"] == root[0].mandate.mandate_id
    assert receipt["subject"] == root[2].key_id
    assert receipt["sequence"] == 1
    assert receipt["paymentHash"] == payment_hash(body)


def test_a_tampered_receipt_fails_verification(state, root):
    decision, _ = _decision(state, root)
    tampered = copy.deepcopy(decision.receipt)
    tampered["decision"] = "deny"
    with pytest.raises(ValueError, match="does not verify"):
        verify_receipt(tampered, public_from_private(state.firewall_key))


def test_a_receipt_from_another_key_fails(state, root):
    decision, _ = _decision(state, root)
    other = generate_keypair()
    with pytest.raises(ValueError, match="different key"):
        verify_receipt(decision.receipt, public_from_private(other))


def test_a_denied_receipt_also_verifies(state, root):
    signed, human, agent = root
    decision = authorize(
        state,
        mandate=signed.to_dict(),
        issuer_public_key=public_from_private(human).to_dict(),
        payment=payment(agent, value="12"),
    )
    assert decision.receipt["decision"] == "deny"
    verify_receipt(decision.receipt, public_from_private(state.firewall_key))
