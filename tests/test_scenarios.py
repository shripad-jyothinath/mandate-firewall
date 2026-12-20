from __future__ import annotations

from mandate_firewall.cli import EXPECTED
from mandate_firewall.scenarios import SCENARIOS, run_all, run_scenario
from mandate_firewall.state import FirewallState


def test_every_scenario_has_an_expectation():
    assert set(SCENARIOS) == set(EXPECTED)


def test_every_scenario_behaves_as_expected():
    state = FirewallState()
    for result in run_all(state):
        expected = EXPECTED[result["name"]]
        assert result["allow"] is expected, (
            f"{result['name']}: expected allow={expected}, "
            f"got codes={result['codes']} reasons={result['reasons']}"
        )


def test_denied_scenarios_carry_a_code():
    state = FirewallState()
    for result in run_all(state):
        if not result["allow"]:
            assert result["codes"], f"{result['name']} denied without a code"


def test_allowed_scenarios_carry_a_receipt():
    state = FirewallState()
    for result in run_all(state):
        if result["allow"]:
            assert result["receipt"] is not None
            assert result["receipt"]["decision"] == "allow"


def test_a_scenario_resets_previous_state():
    state = FirewallState()
    run_scenario(state, "safe-payment")
    assert len(state.audit) == 1
    run_scenario(state, "safe-payment")
    assert len(state.audit) == 1


def test_unknown_scenario_raises():
    state = FirewallState()
    try:
        run_scenario(state, "does-not-exist")
    except KeyError:
        pass
    else:
        raise AssertionError("unknown scenario was accepted")
