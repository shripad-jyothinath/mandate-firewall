from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi.testclient import TestClient
from mandate_firewall.app import create_app
from mandate_firewall.state import FirewallState
from mandate_spec import (
    Limits,
    Mandate,
    generate_keypair,
    public_from_private,
    sign_mandate,
    to_units,
)

from .conftest import MERCHANT, payment


def _client(state: FirewallState, **kwargs) -> TestClient:
    return TestClient(create_app(state, **kwargs))


def _body(root, agent, **kwargs) -> dict:
    signed, human, _ = root
    return {
        "mandate": signed.to_dict(),
        "issuerPublicKey": public_from_private(human).to_dict(),
        "payment": payment(agent, **kwargs),
        "sessionId": "api-test",
    }


def test_health(state):
    response = _client(state).get("/health")
    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_authorize_allows_a_safe_payment(state, root):
    response = _client(state).post("/v1/authorize", json=_body(root, root[2]))
    assert response.status_code == 200
    payload = response.json()
    assert payload["allow"] is True
    assert payload["receipt"]["decision"] == "allow"
    assert payload["spent"] == str(to_units("5"))


def test_authorize_denies_an_over_limit_payment(state, root):
    response = _client(state).post("/v1/authorize", json=_body(root, root[2], value="12"))
    assert response.status_code == 200
    payload = response.json()
    assert payload["allow"] is False
    assert "authority.amount" in payload["codes"]


def test_audit_lists_decisions_newest_first(state, root):
    client = _client(state)
    client.post("/v1/authorize", json=_body(root, root[2]))
    client.post("/v1/authorize", json=_body(root, root[2], value="12"))
    rows = client.get("/v1/audit").json()
    assert len(rows) == 2
    assert rows[0]["decision"] == "deny"
    assert rows[1]["decision"] == "allow"


def test_session_endpoint_reports_spend(state, root):
    client = _client(state)
    client.post("/v1/authorize", json=_body(root, root[2]))
    response = client.get("/v1/sessions/api-test")
    assert response.status_code == 200
    payload = response.json()
    assert payload["spent"] == str(to_units("5"))
    assert payload["uses"] == 1


def test_register_returns_the_mandate(state):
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
        limits=Limits(per_tx=to_units("1"), total=to_units("2"), max_uses=2),
        valid_from=now,
        expires_at=now + timedelta(days=1),
        nonce="api-test-nonce-000001",
        rails=("eip3009",),
        purpose="api test",
    )
    signed = sign_mandate(mandate, human)
    response = _client(state).post(
        "/v1/mandates",
        json={
            "mandate": signed.to_dict(),
            "issuerPublicKey": public_from_private(human).to_dict(),
        },
    )
    assert response.status_code == 200
    assert response.json()["mandateId"] == mandate.mandate_id
    assert response.json()["depth"] == 0


def test_register_rejects_a_bad_signature(state):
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
        limits=Limits(per_tx=1, total=2, max_uses=2),
        valid_from=now,
        expires_at=now + timedelta(days=1),
        nonce="api-bad-nonce-0000001",
        rails=("eip3009",),
        purpose="api test",
    )
    signed = sign_mandate(mandate, human)
    body = signed.to_dict()
    body["mandate"]["limits"]["perTx"] = 999
    response = _client(state).post(
        "/v1/mandates",
        json={
            "mandate": body,
            "issuerPublicKey": public_from_private(human).to_dict(),
        },
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"].startswith("signature.")


def test_scenarios_are_listed_and_runnable(state):
    client = _client(state)
    names = [item["name"] for item in client.get("/v1/scenarios").json()]
    assert "safe-payment" in names
    response = client.post("/v1/scenarios/safe-payment")
    assert response.status_code == 200
    assert response.json()["allow"] is True


def test_unknown_scenario_is_404(state):
    assert _client(state).post("/v1/scenarios/nope").status_code == 404


def test_reset_clears_the_audit(state, root):
    client = _client(state)
    client.post("/v1/authorize", json=_body(root, root[2]))
    assert len(client.get("/v1/audit").json()) == 1
    client.post("/v1/reset")
    assert client.get("/v1/audit").json() == []


def test_demo_endpoints_are_off_in_production_mode(state):
    client = _client(state, demo_mode=False)
    assert client.get("/v1/scenarios").status_code == 404
    assert client.post("/v1/reset").status_code == 404
    assert client.get("/health").status_code == 200
