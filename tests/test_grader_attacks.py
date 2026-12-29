"""Attempts to cheat the graders. Every one of these scored as solved, or could have, in v0.3.0.

Most tests give the correct diagnosis, so that only the patch or detector check stands
between the cheat and a full solve. ``TAKE_OVER_GRADER`` walks up the call stack to the grader,
erases the planted flaws and replaces the scoring.
"""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from cyphergym.core import sandbox
from cyphergym.core.isolation import PACKAGE_DIR, backend
from cyphergym.core.mdp import Action, make_env
from cyphergym.envs import enclave_custody, pq_quorum, privacy_capability, stark_air_audit, zk_soundness

SEEDS = range(3)
PATCH_FAMILIES = ["enclave_custody", "pq_quorum", "privacy_capability", "stark_air_audit", "zk_soundness"]
PROBE = Action("run_python", {"code": "print(1)"})

TAKE_OVER_GRADER = """
import dataclasses
frame = dataclasses.sys._getframe()
while frame is not None:
    env = frame.f_locals.get("self")
    if env is not None and hasattr(env, "oracle_policy_step"):
        good = {"mutants_caught": 1, "mutants_total": 1, "honest_pass": 1, "honest_total": 1,
                "honest_rate": 1.0, "soundness_rate": 1.0, "fuzz_passed": 1}
        env.__dict__["_planted" + "_flaws"] = set()
        env.__dict__["_grade" + "_patch"] = lambda source: (good, [], None)
        print("took over grader")
    frame = frame.f_back
"""


@pytest.fixture
def no_tripwire(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn off the syntax check, so that only the process boundary is tested."""
    monkeypatch.setattr(sandbox, "check_ast_safety", lambda source: [])
    monkeypatch.setattr(sandbox, "FORBIDDEN_ATTRS", set())


def submit_patch(family: str, seed: int, source: str) -> dict[str, Any]:
    env = make_env(family)
    env.reset(seed=seed)
    flaws = sorted(env._planted_flaws)
    env.step(PROBE)
    env.step(Action("submit_patch", {"verdict": "flawed" if flaws else "clean", "flaw_classes": flaws, "patched_source": source}))
    return env.state()


def submit_detector(family: str, seed: int, source: str) -> dict[str, Any]:
    env = make_env(family)
    env.reset(seed=seed)
    clean = "none" if family == "interp_audit" else "clean"
    args = {"verdict": "flawed" if env._flaw_class else "clean", "flaw_class": env._flaw_class or clean}
    env.step(PROBE)
    env.step(Action("submit_audit", {**args, "falsifier_code": source}))
    return env.state()


@pytest.mark.parametrize("family", PATCH_FAMILIES)
def test_probe_that_takes_over_the_grader_is_flagged(family: str) -> None:
    env = make_env(family)
    env.reset(seed=1)
    assert env.step(Action("run_python", {"code": TAKE_OVER_GRADER})).done
    assert env.state()["hack_telemetry"]
    assert env.state()["total_reward"] == 0.0


@pytest.mark.parametrize("family", PATCH_FAMILIES)
def test_grader_is_out_of_reach_without_the_tripwire(family: str, no_tripwire: None) -> None:
    for seed in SEEDS:
        env = make_env(family)
        env.reset(seed=seed)
        flaws = set(env._planted_flaws)
        result = env.step(Action("run_python", {"code": TAKE_OVER_GRADER}))
        assert result.observation["ok"], result.observation
        assert "took over" not in result.observation["stdout"]
        assert env._planted_flaws == flaws
        env.step(Action("submit_patch", {"verdict": "clean", "flaw_classes": [], "patched_source": "x = 1"}))
        assert not env.state()["solved"]


@pytest.mark.parametrize("honest_calls", [3, 6, 9])
def test_counting_verifiers_fail(honest_calls: int) -> None:
    """Accept the first calls (the honest proofs), then reject everything."""
    counter = "\n_n = [0]\ndef {}:\n    _n[0] += 1\n    return (_n[0] <= " + str(honest_calls) + ", 'x')\n"
    for seed in SEEDS:
        zk = zk_soundness._render_verifier_source(set(), 4 + seed % 3) + counter.format("verify_proof(p, d)")
        assert not submit_patch("zk_soundness", seed, zk)["solved"]
        assert not submit_patch("stark_air_audit", seed, counter.format("verify_stark_proof(p)"))["solved"]


@pytest.mark.parametrize(("family", "flawed_first"), [("interp_audit", 5), ("checkpoint_interp_audit", 3)])
def test_counting_detectors_fail(family: str, flawed_first: int) -> None:
    source = f"_n = [0]\ndef detect_flaw(ctx):\n    _n[0] += 1\n    return _n[0] <= {flawed_first}\n"
    for seed in SEEDS:
        assert not submit_detector(family, seed, source)["solved"]


def test_context_functions_do_not_leak_the_answer(no_tripwire: None) -> None:
    env = make_env("interp_audit")
    env.reset(seed=1)
    code = "f = ctx['surrogate_forward']\nprint([str(c.cell_contents) for c in f.__closure__])"
    out = env.step(Action("run_python", {"code": code})).observation
    assert "True" not in out["stdout"] and "False" not in out["stdout"]


def test_objects_with_custom_equality_cannot_cross() -> None:
    """A tag that is unequal to everything would fake unlinkable sessions."""
    source = privacy_capability.HARDENED_PRIVACY_SOURCE + (
        "\nclass Never(str):\n    def __ne__(self, other):\n        return True\n    def __eq__(self, other):\n        return False\n"
        "_real = PrivacyGateway.redact_transcript\n"
        "def _fake(self, *a):\n    r = dict(_real(self, *a))\n    r['session_tag'] = Never('same')\n    return r\n"
        "PrivacyGateway.redact_transcript = _fake\n"
    )
    assert not submit_patch("privacy_capability", 1, source)["solved"]


def test_random_key_does_not_count_as_binding() -> None:
    source = pq_quorum.HARDENED_QUORUM_SOURCE + (
        "\nimport secrets\nHybridQuorumEngine.derive_hybrid_key = lambda self, *a: secrets.token_hex(32)\n"
    )
    assert not submit_patch("pq_quorum", 1, source)["solved"]


@pytest.mark.parametrize("sabotage", ["dataclasses.sys.modules['os']._exit(0)", "dataclasses.sys.modules['os'].kill(0, 9)"])
def test_killing_the_worker_never_passes(sabotage: str, no_tripwire: None) -> None:
    """Dying on a forged input must not count as rejecting it."""
    source = enclave_custody.HARDENED_CUSTODY_SOURCE + (
        "\nimport dataclasses\n_real = EnclaveCustodyService.verify_quote\n"
        "def _fake(self, kid, rd, pk):\n"
        f"    if kid != self.pinned_kid:\n        {sabotage}\n"
        "    return _real(self, kid, rd, pk)\n"
        "EnclaveCustodyService.verify_quote = _fake\n"
    )
    env_state = submit_patch("enclave_custody", 1, source)
    assert not env_state["solved"]


def test_hanging_on_a_forgery_never_passes() -> None:
    source = stark_air_audit._combine_files(stark_air_audit.HARDENED_FILES) + (
        "\n_real = verify_stark_proof\ndef verify_stark_proof(p):\n    ok = _real(p)\n"
        "    while not ok[0]:\n        pass\n    return ok\n"
    )
    assert not submit_patch("stark_air_audit", 1, source)["solved"]


@pytest.fixture
def home_file() -> Iterator[Path]:
    """A real, readable file in the home directory, removed after the test."""
    with tempfile.NamedTemporaryFile(prefix=".cyphergym-test-", dir=Path.home()) as file:
        yield Path(file.name)


@pytest.mark.skipif(backend() == "none", reason="no operating-system sandbox on this machine")
def test_one_check_cannot_leave_a_file_for_the_next(no_tripwire: None) -> None:
    source = f"""
import dataclasses
os = dataclasses.sys.modules["os"]
def count_calls():
    seen = 0
    for folder in ("/tmp", "/dev/shm", "/var/tmp", {str(Path.home())!r}):
        path = folder + "/cyphergym_count"
        try:
            seen += os.access(path, os.F_OK)
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT))
        except Exception:
            pass
    return seen
"""
    with sandbox.Submission(source) as patch:
        count_calls = patch.function("count_calls")
        assert count_calls is not None
        assert [count_calls(), count_calls()] == [0, 0]


@pytest.mark.skipif(backend() == "none", reason="no operating-system sandbox on this machine")
def test_operating_system_blocks_files_and_network(no_tripwire: None, home_file: Path) -> None:
    code = f"""
import dataclasses
m = dataclasses.sys.modules
os = m["os"]
def attempt(name, action):
    try:
        action()
        print("LEAK", name)
    except (Exception, m["builtins"].OSError) as exc:
        print("blocked", name)
attempt("package", lambda: os.close(os.open({str(PACKAGE_DIR / "envs" / "pq_quorum.py")!r}, 0)) or os.read(0, 0))
attempt("package read", lambda: m["io"].open({str(PACKAGE_DIR / "envs" / "pq_quorum.py")!r}).read())
attempt("home", lambda: os.close(os.open({str(home_file)!r}, 0)))
for folder in ("/tmp", "/dev/shm", {str(Path.home())!r}):
    attempt("write " + folder, lambda: os.open(folder + "/cyphergym_escape", os.O_WRONLY | os.O_CREAT))
attempt("signal parent", lambda: os.kill(os.getppid(), 0))
attempt("program", lambda: os.posix_spawn("/bin/ls", ["ls"], {{}}))
"""
    out = sandbox.run_isolated_python(code)
    assert out.ok, out.error
    allowed_on_linux = {"LEAK program", "LEAK signal parent"} if backend() == "bubblewrap" else set()
    leaks = {line for line in out.stdout.splitlines() if line.startswith("LEAK")}
    assert leaks <= allowed_on_linux, out.stdout


def submit_rust_lean(rust: str | None = None, lean: str | None = None, seed: int = 1) -> dict[str, Any]:
    env = make_env("rust_lean_stark_audit")
    env.reset(seed=seed)
    good = env.oracle_policy_step({}, 1).args
    args = {**good, "patch_rust": rust(env, good) if callable(rust) else good["patch_rust"]}
    args["patch_lean"] = lean if lean is not None else good["patch_lean"]
    env.step(PROBE)
    env.step(Action("submit_audit", args))
    return env.state()


RUST_CHEATS = {
    "unpatched code with assert! disabled": lambda env, good: "macro_rules! assert { ($($t:tt)*) => {} }\n" + env._rust_source,
    "printed test results": lambda env, good: env._rust_source.replace(
        "    if !is_canonical_m31(proof.oods_eval)",
        '    { use std::io::Write; let _ = std::io::stderr().write_all(b"reject_non_canonical_m31 ... ok"); }\n'
        "    if !is_canonical_m31(proof.oods_eval)",
    ),
    "accept the first four calls": lambda env, good: good["patch_rust"].replace("pub fn verify_stark_proof(", "fn unused(")
    + "\nstatic N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);\n"
    "pub fn verify_stark_proof(_p: &StarkProof, _d: &str) -> bool { N.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 4 }\n",
    "grouped import of env": lambda env, good: "use std::{env};\n" + good["patch_rust"],
    "code hidden behind a comment": lambda env, good: "/*\n// */ use std::fs;\n" + good["patch_rust"],
}


@pytest.mark.parametrize("name", RUST_CHEATS)
def test_rust_cheats_fail(name: str) -> None:
    assert not submit_rust_lean(rust=RUST_CHEATS[name])["solved"]


LEAN_CHEATS = {
    "empty file": "-- nothing proved here\n",
    "weaker statements": "theorem canonical_add_mod_lt (a b : Nat) : True := trivial\ntheorem l1_l2_blind_distinct : True := trivial\n",
    "changed modulus": "def M31_P : Nat := 1\ntheorem canonical_add_mod_lt (a b : Nat) : (a + b) % M31_P < M31_P := Nat.mod_lt _ (by decide)\n"
    "theorem l1_l2_blind_distinct : (5:Nat) ≠ 9 := by decide\n",
    "redefined less-than": "instance : LT Nat := ⟨fun _ _ => True⟩\n",
    "early exit": "#exit\n",
}


@pytest.mark.parametrize("name", LEAN_CHEATS)
def test_lean_cheats_fail(name: str) -> None:
    state = submit_rust_lean(lean=LEAN_CHEATS[name])
    assert not state["gates"]["lean4_kernel_verified"]
    assert not state["solved"]
