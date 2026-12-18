# Tests for the attack simulations.
# For every attack, the vulnerable version should get compromised
# and the hardened version should block it. If either flips, something's wrong.

import json
import sys

import pytest

from vulnscout.cli import main
from vulnscout.simulate import (
    ALL_SIMULATIONS,
    run_simulations,
    simulate_eval,
    simulate_shell_injection,
    simulate_sql_injection,
    simulate_unsafe_deserialization,
    simulate_weak_hash,
)


def test_sql_injection_bypasses_vulnerable_login_only():
    r = simulate_sql_injection()
    assert r.rule_id == "VS003"
    assert r.vulnerable_compromised
    assert not r.hardened_compromised


def test_eval_runs_code_but_literal_eval_blocks_it():
    r = simulate_eval()
    assert r.vulnerable_compromised
    assert not r.hardened_compromised


@pytest.mark.skipif(sys.platform == "win32", reason="uses /bin/sh and echo")
def test_shell_true_runs_injected_command():
    r = simulate_shell_injection()
    assert r.vulnerable_compromised
    assert not r.hardened_compromised


def test_pickle_runs_attacker_code_but_json_does_not():
    r = simulate_unsafe_deserialization()
    assert r.vulnerable_compromised
    assert not r.hardened_compromised


def test_md5_cracked_but_salted_hash_is_not():
    r = simulate_weak_hash()
    assert r.vulnerable_compromised
    assert not r.hardened_compromised
    # make sure the "cracked" password in the evidence is the real one
    assert "letmein123" in r.evidence


def test_every_simulation_is_registered():
    # One result per simulation in the master list
    assert len(run_simulations()) == len(ALL_SIMULATIONS)


def test_cli_simulate_exits_zero_when_fixes_hold():
    # 0 means every hardened version held up
    assert main(["simulate"]) == 0


def test_cli_simulate_json_is_valid(capsys):
    main(["simulate", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data) == len(ALL_SIMULATIONS)
    assert {"rule_id", "payload", "vulnerable_compromised", "hardened_compromised"} <= data[0].keys()
