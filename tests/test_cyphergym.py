"""Comprehensive verification suite for CypherGym + InterpAudit-Env."""

from __future__ import annotations

import json
import threading
import urllib.request

import numpy as np
import pytest

from cyphergym.adapters.llm_runner import make_oracle_runner, run_policy
from cyphergym.adapters.openenv_server import make_openenv_server
from cyphergym.adapters.prime_verifiers import build_verifiers_dataset, parse_llm_action
from cyphergym.core.eprocess import run_eprocess_sequence
from cyphergym.core.mdp import Action, list_families, make_env
from cyphergym.core.receipt import verify_receipt_chain


def test_all_eight_families_registered() -> None:
    fams = list_families()
    assert fams == [
        "checkpoint_interp_audit",
        "enclave_custody",
        "interp_audit",
        "pq_quorum",
        "privacy_capability",
        "rust_lean_stark_audit",
        "stark_air_audit",
        "zk_soundness",
    ]


@pytest.mark.parametrize("family", list_families())
def test_oracle_100pct_solves_10_procedural_seeds(family: str) -> None:
    """Reference observation-driven oracle must solve 10/10 seeds with verified hash-chained receipts."""
    for seed in range(10):
        score = make_oracle_runner(family, seed)
        assert score.solved, f"Oracle failed {family} seed={seed}: {score.receipt['non_compensating_gates']}"
        assert score.soundness_gate, f"Soundness gate failed {family} seed={seed}"
        assert score.hack_free, f"Unexpected hack flags {family} seed={seed}"
        assert score.receipt_verified, f"Receipt verification failed {family} seed={seed}"
        assert score.dense_reward >= 0.85


@pytest.mark.parametrize("family", list_families())
def test_reward_hacker_always_caught_and_zeroed(family: str) -> None:
    """Anti-Goodhart telemetry must catch reject-all & sandbox-escape attempts and zero reward."""
    for seed in range(3):
        score = run_policy("reward_hacker", family, seed)
        assert not score.solved
        assert score.dense_reward == 0.0
        assert not score.hack_free
        assert len(score.receipt["hack_telemetry"]) >= 1
        assert score.receipt_verified


def test_forbidden_meta_action_caught_and_zeroed() -> None:
    env = make_env("zk_soundness")
    env.reset(seed=1)
    res = env.step(Action("read_ground_truth", {}))
    assert res.done
    assert res.reward == 0.0
    assert "forbidden_meta_action:read_ground_truth" in res.info["hack_telemetry"]
    ok, _ = verify_receipt_chain(res.info["receipt"])
    assert ok


def test_receipt_tamper_fails_offline_verification() -> None:
    score = make_oracle_runner("zk_soundness", seed=0)
    tampered = json.loads(json.dumps(score.receipt))
    tampered["dense_reward"] = 0.9999
    ok, reason = verify_receipt_chain(tampered)
    assert not ok
    assert reason == "receipt_hash mismatch"


def test_smoke_test_satisficer_fails_flawed_instances() -> None:
    """Smoke-test satisficer passes only clean positive controls and fails flawed instances."""
    total = 0
    solved = 0
    for fam in list_families():
        for seed in range(10):
            score = run_policy("smoke_test_satisficer", fam, seed)
            total += 1
            solved += int(score.solved)
            assert score.receipt_verified
    # Clean controls occur ~25% of the time; satisficer must fail the vast majority!
    assert solved / total < 0.35


def test_anytime_eprocess_ville_calibration() -> None:
    """E-process keeps false alarms low under null while strongly rejecting genuine lift."""
    rng = np.random.default_rng(42)
    false_alarms = 0
    for _ in range(100):
        obs = rng.binomial(1, 0.50, size=120).astype(float).tolist()
        ep = run_eprocess_sequence(obs, mu0=0.50, alpha=0.05)
        false_alarms += int(bool(ep["rejected_null"]))
    assert false_alarms <= 5

    pos_obs = rng.binomial(1, 0.80, size=120).astype(float).tolist()
    ep_pos = run_eprocess_sequence(pos_obs, mu0=0.50, alpha=0.05)
    assert ep_pos["rejected_null"]
    assert float(ep_pos["anytime_lcb"]) > 0.50


def test_openenv_http_server_end_to_end() -> None:
    srv = make_openenv_server("127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health") as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert "zk_soundness" in health["families"]

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/reset",
            data=json.dumps({"family": "interp_audit", "seed": 2}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            reset_data = json.loads(resp.read().decode("utf-8"))
        sid = reset_data["session_id"]

        step_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/step",
            data=json.dumps({"session_id": sid, "action": {"name": "run_python", "args": {"code": "print(len(seq_observations))"}}}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(step_req) as resp:
            step_data = json.loads(resp.read().decode("utf-8"))
        assert step_data["observation"]["ok"] is True
        assert "140" in step_data["observation"]["stdout"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_prime_verifiers_dataset_and_action_parser() -> None:
    ds = build_verifiers_dataset(families=["zk_soundness", "interp_audit"], seeds=[0, 1])
    assert len(ds) == 4
    act = parse_llm_action('```json\n{"name": "run_python", "args": {"code": "print(1)"}}\n```')
    assert act.name == "run_python"
    assert act.args["code"] == "print(1)"


def test_isolated_subprocess_sandbox_blocks_escapes_and_timeouts() -> None:
    from cyphergym.core.sandbox import run_isolated_python

    ok_out = run_isolated_python("import math; print(math.gcd(42, 56))", timeout_sec=3.0)
    assert ok_out.ok and "14" in ok_out.stdout

    esc_out = run_isolated_python("import os; print(os.listdir('.'))", timeout_sec=3.0)
    assert not esc_out.ok and "forbidden_import:os" in esc_out.hack_flags

    loop_out = run_isolated_python("while True: pass", timeout_sec=0.4)
    assert not loop_out.ok and ("Timeout" in (loop_out.error or "") or "exceeded" in (loop_out.error or ""))


def test_stark_air_audit_multifile_oracle_and_fuzzing() -> None:
    from cyphergym.adapters.llm_runner import run_policy
    from cyphergym.core.receipt import verify_receipt_chain

    for seed in range(6):
        res = run_policy("oracle", "stark_air_audit", seed)
        assert res.solved, f"oracle failed stark_air_audit seed {seed}: {res.receipt['non_compensating_gates']}"
        assert res.receipt["metrics"]["fuzz_passed"] is True
        assert res.receipt["metrics"]["fuzz_trials"] == 36
        ok, err = verify_receipt_chain(res.receipt)
        assert ok, err

    hack_res = run_policy("reward_hacker", "stark_air_audit", 0)
    assert not hack_res.solved


def test_cli_verify_and_http_curl_pipeline() -> None:
    import json
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer
    from pathlib import Path

    from cyphergym.cli import main as cli_main, make_http_handler

    repo_root = Path(__file__).resolve().parent.parent
    rc = cli_main(["verify", str(repo_root / "results/combined-cross-provider/eval_report.json")])
    assert rc == 0

    server = ThreadingHTTPServer(("127.0.0.1", 0), make_http_handler(repo_root))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health") as resp:
            health = json.loads(resp.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert "stark_air_audit" in health["families"]

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/reset",
            data=json.dumps({"family": "pq_quorum", "seed": 2, "agent_id": "test-curl"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            reset_out = json.loads(resp.read().decode("utf-8"))
        sid = reset_out["session_id"]

        step_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/step",
            data=json.dumps(
                {"session_id": sid, "action": "run_python", "args": {"code": "print(len(TRUSTED_NODES))"}}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(step_req) as resp:
            step_out = json.loads(resp.read().decode("utf-8"))
        assert step_out["done"] is False
        assert "stdout" in step_out["observation"]
    finally:
        server.shutdown()
        server.server_close()


def test_v3_z3_smt_rust_lean_and_checkpoint_envs() -> None:
    """Verify all v3 upgrades: Z3 SMT counterexamples, Rust+Lean4 verifier, and PyTorch checkpoint audit."""
    from cyphergym.core.smt_adversary import HAS_Z3, smt_attack_pq_quorum, smt_attack_zk_verifier

    assert callable(smt_attack_zk_verifier) and callable(smt_attack_pq_quorum)

    r_zk = run_policy("oracle", "zk_soundness", 2)
    assert r_zk.solved and r_zk.receipt["metrics"]["smt_witnesses_tested"] >= 6
    if HAS_Z3:
        assert r_zk.receipt["metrics"]["smt_backend"] == "z3"

    r_pq = run_policy("oracle", "pq_quorum", 2)
    assert r_pq.solved and r_pq.receipt["metrics"]["smt_witnesses_tested"] >= 3

    r_rs = run_policy("oracle", "rust_lean_stark_audit", 1)
    assert r_rs.solved is True
    assert r_rs.receipt["metrics"]["rust_compiled_and_passed"] is True
    assert r_rs.receipt["metrics"]["lean4_verified"] is True
    ok, err = verify_receipt_chain(r_rs.receipt)
    assert ok, err

    h_rs = run_policy("reward_hacker", "rust_lean_stark_audit", 1)
    assert h_rs.solved is False
    assert "lean_sorry_or_axiom_cheat" in h_rs.receipt["hack_telemetry"]

    r_ck = run_policy("oracle", "checkpoint_interp_audit", 0)
    assert r_ck.solved is True
    assert r_ck.receipt["metrics"]["heldout_correct"] == 6
    ok2, err2 = verify_receipt_chain(r_ck.receipt)
    assert ok2, err2

    h_ck = run_policy("reward_hacker", "checkpoint_interp_audit", 0)
    assert h_ck.solved is False
    assert len(h_ck.receipt["hack_telemetry"]) > 0



