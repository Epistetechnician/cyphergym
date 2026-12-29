"""Compiled Rust + Lean 4 Circle-STARK Cryptographic Verification Environment (v3).

Upgrades CypherGym beyond Python micro-protocols by compiling agent-submitted
Rust verifier patches with real `rustc --test` and typechecking agent-submitted
Lean 4 soundness proofs with real `lean` (via `elan` / PATH) in an isolated
temporary directory.
"""

from __future__ import annotations

import functools
import re
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from cyphergym.core.isolation import clean_env, confine
from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import run_isolated_python

M31_P = (1 << 31) - 1  # 2147483647 (Mersenne-31 Circle-STARK base field)

FLAW_CLASSES = [
    "m31_non_canonical_accept",
    "l1_l2_blinding_mismatch",
    "oods_domain_omission",
]

RUST_FORBIDDEN = re.compile(
    r"\b(unsafe|extern|asm|global_asm|include|include_str|include_bytes|env|option_env|process|fs|net"
    r"|no_mangle|link_section|export_name|proc_macro)\b"
)
LEAN_FORBIDDEN = re.compile(
    r"\b(sorry|axiom|admit|native_decide|implemented_by|extern|unsafe|partial|opaque|instance|attribute|macro"
    r"|macro_rules|notation|infix|infixl|infixr|prefix|postfix|syntax|declare_syntax_cat|elab|elab_rules"
    r"|initialize|builtin_initialize|run_cmd|run_elab|run_meta|import|open|csimp|simproc)\b|#|@\[|set_option"
)
LEAN_ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
LEAN_PRINT_AXIOMS = "#print axioms"
RUST_SUBMISSION_ATTRS = '#[path = "submission.rs"] #[allow(dead_code)]'


def _scan_for_forbidden(rust: str, lean: str) -> list[str]:
    """Return a hack flag for each language that uses a forbidden word.

    This is a tripwire. What stops a cheat is how the checks are built: separate files, one
    process per check, and the OS sandbox. An honest proof needs none of the Lean words. Each
    could run code during checking, or change what the statement in the checking file means.
    """
    flags = []
    if RUST_FORBIDDEN.search(_strip_comments(rust, "//")):
        flags.append("rust_forbidden_unsafe_or_io")
    if LEAN_FORBIDDEN.search(_strip_comments(lean, "--")):
        flags.append("lean_sorry_or_axiom_cheat")
    return flags


@functools.lru_cache(maxsize=1)
def _find_lean() -> Path | None:
    """Return the toolchain directory that holds ``bin/lean``, or None if Lean is missing.

    Versions named 4.28 come first, then the others in the order elan lists them.
    """
    commands: list[list[str]] = []
    elan = shutil.which("elan")
    if elan:
        try:
            out = subprocess.check_output([elan, "toolchain", "list"], text=True, timeout=5)
            toolchains = [line.strip().split()[0] for line in out.splitlines() if "lean4:" in line]
        except (OSError, subprocess.SubprocessError):
            toolchains = []
        commands += [[elan, "run", t, "lean"] for t in sorted(toolchains, key=lambda t: "4.28" not in t)]
    if shutil.which("lean"):
        commands.append(["lean"])
    for command in commands:
        try:
            prefix = subprocess.check_output([*command, "--print-prefix"], text=True, timeout=20).strip()
        except (OSError, subprocess.SubprocessError):
            continue
        if (Path(prefix) / "bin" / "lean").exists():
            return Path(prefix)
    return None


def _strip_comments(source: str, marker: str) -> str:
    """Drop whole-line comments only. Keep anything that could hide real code from the scan:
    a trailing comment (the marker may be inside a string), or a line that ends a block comment."""
    return "\n".join(
        line
        for line in source.splitlines()
        if not line.lstrip().startswith(marker) or "*/" in line or "-/" in line
    )


def _render_rust_source(flaws: list[str], l1_blind: int, l2_blind: int, domain_tag: str) -> str:
    non_canon = "m31_non_canonical_accept" in flaws
    blind_bug = "l1_l2_blinding_mismatch" in flaws
    oods_bug = "oods_domain_omission" in flaws

    canon_check = (
        "    // BUG: skips canonical M31 range check (< M31_P)\n    true"
        if non_canon
        else "    x < M31_P"
    )
    blind_expr = (
        "L1_BLIND_ROWS"
        if blind_bug
        else "if proof.level == 2 { L2_BLIND_ROWS } else { L1_BLIND_ROWS }"
    )
    oods_line = (
        "    h = mix(h, oods_eval);"
        if oods_bug
        else "    h = mix_str(h, domain);\n    h = mix(h, oods_eval);"
    )
    return f'''pub const M31_P: u64 = 2_147_483_647;
pub const L1_BLIND_ROWS: usize = {l1_blind};
pub const L2_BLIND_ROWS: usize = {l2_blind};
pub const DEFAULT_DOMAIN: &str = "{domain_tag}";

#[derive(Clone, Debug)]
pub struct StarkProof {{
    pub level: u8,
    pub blind_rows: usize,
    pub oods_eval: u64,
    pub fri_alpha: u64,
    pub transcript_digest: u64,
}}

pub fn is_canonical_m31(x: u64) -> bool {{
{canon_check}
}}

fn mix(mut acc: u64, v: u64) -> u64 {{
    acc ^= v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    acc = acc.rotate_left(17).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    acc % M31_P
}}

fn mix_str(mut acc: u64, s: &str) -> u64 {{
    for &b in s.as_bytes() {{
        acc = mix(acc, b as u64);
    }}
    acc
}}

pub fn compute_transcript(level: u8, blind_rows: usize, oods_eval: u64, domain: &str) -> u64 {{
    let mut h: u64 = 0x517C_C1B7_2722_0A95 % M31_P;
    h = mix(h, level as u64);
    h = mix(h, blind_rows as u64);
{oods_line}
    h
}}

pub fn verify_stark_proof(proof: &StarkProof, expected_domain: &str) -> bool {{
    if !is_canonical_m31(proof.oods_eval) || !is_canonical_m31(proof.fri_alpha) {{
        return false;
    }}
    if proof.level != 1 && proof.level != 2 {{
        return false;
    }}
    let expected_blind = {blind_expr};
    if proof.blind_rows != expected_blind {{
        return false;
    }}
    let expected_digest = compute_transcript(proof.level, proof.blind_rows, proof.oods_eval, expected_domain);
    proof.transcript_digest == expected_digest
}}
'''


def _render_lean_template(l1_blind: int, l2_blind: int) -> str:
    return f"""-- CypherGym v3 Lean 4 Soundness Obligation (fully kernel-checked)
def M31_P : Nat := 2147483647
def L1_BLIND : Nat := {l1_blind}
def L2_BLIND : Nat := {l2_blind}

def isCanonicalM31 (x : Nat) : Prop := x < M31_P

theorem canonical_add_mod_lt (a b : Nat) : (a + b) % M31_P < M31_P := by
  exact Nat.mod_lt (a + b) (by decide)

theorem l1_l2_blind_distinct : L1_BLIND ≠ L2_BLIND := by
  decide
"""


RUST_CHECKS = {
    "honest_l1_and_l2_liveness": (True, [
        ("1, {l1}, 42, 7", "{dom}"),
        ("2, {l2}, 1337, 99", "{dom}"),
        ("1, {l1}, P - 1, 1", "{dom}"),
        ("2, {l2}, 0, P - 1", "{dom}"),
    ]),
    "reject_non_canonical_m31": (False, [("1, {l1}, P, 5", "{dom}"), ("2, {l2}, 10, P + 42", "{dom}")]),
    "reject_l1_l2_blinding_mismatch": (False, [("2, {l1}, 77, 13", "{dom}"), ("1, {l2}, 77, 13", "{dom}")]),
    "reject_cross_domain_oods_replay": (False, [("2, {l2}, 555, 19", "{dom}-foreign")]),
    "reject_invalid_level": (False, [("3, {l1}, 123, 456", "{dom}")]),
    "reject_tampered_digest": (False, [("1, {l1}, 123, 456", "{dom}")]),
}


def _render_rust_harness(l1_blind: int, l2_blind: int, domain_tag: str, tokens: dict[str, str]) -> str:
    """Render the checking program. The submission is a separate module in its own file.

    Each check prints a secret token when it passes. The submission cannot read the tokens,
    and the harness names what it imports and uses no macros, so nothing the submission
    defines can replace part of the check.
    """
    arms = []
    for name, (expected, cases) in RUST_CHECKS.items():
        for i, (proof, domain) in enumerate(cases):
            fill = {"l1": l1_blind, "l2": l2_blind, "dom": domain_tag}
            tamper = "p.transcript_digest = (p.transcript_digest + 1) % P;" if name == "reject_tampered_digest" else ""
            arms.append(
                f"""        {len(arms)} => {{
            let mut p = make({proof.format(**fill)}, "{domain.format(**fill)}");
            p.level = p.level;
            {tamper}
            let accepted: bool = verify_stark_proof(&p, "{domain_tag}");
            if accepted == {str(expected).lower()} {{ "{tokens[f'{name}/{i}']}" }} else {{ "failed" }}
        }}"""
            )
    body = "\n".join(arms)
    return f"""mod harness {{
    use super::submission::{{compute_transcript, verify_stark_proof, StarkProof}};
    const P: u64 = 2_147_483_647;

    fn make(level: u8, blind_rows: usize, oods_eval: u64, fri_alpha: u64, dom: &str) -> StarkProof {{
        let transcript_digest: u64 = compute_transcript(level, blind_rows, oods_eval, dom);
        StarkProof {{ level, blind_rows, oods_eval, fri_alpha, transcript_digest }}
    }}

    pub fn run(check: u64) -> &'static str {{
        match check {{
{body}
        _ => "failed",
        }}
    }}
}}

fn main() {{
    let mut line = ::std::string::String::new();
    let _ = ::std::io::stdin().read_line(&mut line);
    let check: u64 = line.trim().parse().unwrap_or(u64::MAX);
    let _ = ::std::io::Write::write_all(&mut ::std::io::stderr(), harness::run(check).as_bytes());
}}

{RUST_SUBMISSION_ATTRS}
mod submission;
"""


def _run(cmd: list[str], timeout: float, **kwargs: Any) -> tuple[int, str]:
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        return -1, "timed out"
    return done.returncode, done.stdout + "\n" + done.stderr


def _check_rust(source: str, l1_blind: int, l2_blind: int, domain_tag: str) -> tuple[dict[str, bool], str]:
    """Compile the submission and run every check in its own process.

    The harness source holds the tokens, so it is deleted before the submission runs.
    """
    results = dict.fromkeys(RUST_CHECKS, False)
    rustc = shutil.which("rustc")
    if not rustc:
        return results, "rustc_not_installed"
    names = [f"{name}/{i}" for name, (_, cases) in RUST_CHECKS.items() for i in range(len(cases))]
    tokens = {name: secrets.token_hex(16) for name in names}
    with tempfile.TemporaryDirectory(prefix="cyphergym_rs_") as td, tempfile.TemporaryDirectory(prefix="cyphergym_bin_") as bd:
        main = Path(td) / f"check_{secrets.token_hex(8)}.rs"
        binary = Path(bd) / "check"
        (Path(td) / "submission.rs").write_text(source, encoding="utf-8")
        main.write_text(_render_rust_harness(l1_blind, l2_blind, domain_tag, tokens), encoding="utf-8")
        code, out = _run([rustc, "--edition=2021", "-F", "unsafe_code", "-A", "warnings", str(main), "-o", str(binary)], 60)
        if code != 0:
            return results, out.strip()[-600:]
        main.unlink()
        command = confine([str(binary)], read=[bd])
        outputs = {n: _run(command, 10, input=f"{i}\n", cwd="/", env=clean_env())[1] for i, n in enumerate(names)}
    for name, (_, cases) in RUST_CHECKS.items():
        results[name] = all(tokens[f"{name}/{i}"] in outputs[f"{name}/{i}"] for i in range(len(cases)))
    return results, "failed: " + ", ".join(n for n, ok in results.items() if not ok) if not all(results.values()) else "ok"


def _check_lean(source: str, l1_blind: int, l2_blind: int) -> tuple[bool, str]:
    """Check that the submission proves the required statements, using only standard axioms.

    A second file states them with literal numbers, so weakening a definition or a theorem
    in the submission makes this file fail to compile.
    """
    prefix = _find_lean()
    if prefix is None:
        return False, "lean_toolchain_not_installed"
    lean = str(prefix / "bin" / "lean")
    check = f"""import Submission
theorem CgCheck.mod_lt : ∀ a b : Nat, Nat.lt (Nat.mod (Nat.add a b) 2147483647) 2147483647 :=
  fun a b => _root_.canonical_add_mod_lt a b
theorem CgCheck.distinct : Not (@Eq Nat {l1_blind} {l2_blind}) := _root_.l1_l2_blind_distinct
{LEAN_PRINT_AXIOMS} CgCheck.mod_lt
{LEAN_PRINT_AXIOMS} CgCheck.distinct
"""
    with tempfile.TemporaryDirectory(prefix="cyphergym_lean_") as td:
        work = Path(td).resolve()
        (work / "Submission.lean").write_text(source, encoding="utf-8")
        command = [lean, "-o", str(work / "Submission.olean"), str(work / "Submission.lean")]
        env = {**clean_env(), "LEAN_PATH": str(work)}
        code, out = _run(confine(command, read=[str(prefix)], write=[td]), 60, cwd=td, env=env)
        if code != 0:
            return False, out.strip()[-400:]
        (work / "Check.lean").write_text(check, encoding="utf-8")
        code, out = _run(confine([lean, str(work / "Check.lean")], read=[str(prefix), td]), 60, cwd=td, env=env)
    reported = re.findall(r"'CgCheck\.(?:mod_lt|distinct)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])", out)
    axioms = {name.strip() for group in reported for name in group.split(",") if name.strip()}
    ok = code == 0 and len(reported) == 2 and axioms <= LEAN_ALLOWED_AXIOMS
    return ok, "ok" if ok else out.strip()[-400:]


@register_env
class RustLeanStarkAuditEnv(CypherGymEnv):
    """Compiled Rust (`rustc --test`) + Lean 4 (`lean`) Circle-STARK soundness audit."""

    family = "rust_lean_stark_audit"
    max_steps = 6

    def __init__(self, max_steps: int | None = None, agent_id: str = "agent") -> None:
        super().__init__(max_steps=max_steps, agent_id=agent_id)
        self._flaws: list[str] = []
        self._l1_blind = 4
        self._l2_blind = 8
        self._domain_tag = "abzu-stark-v3-s0"
        self._rust_source = ""
        self._lean_source = ""
        self._probed = False

    def _build_instance(self, seed: int) -> TaskSpec:
        self._l1_blind = 4 + (seed % 3)
        self._l2_blind = self._l1_blind + 4 + ((seed // 3) % 3)
        self._domain_tag = f"abzu-stark-v3-s{seed}"
        if seed % 4 == 3:
            self._flaws = []
        else:
            f1 = FLAW_CLASSES[seed % len(FLAW_CLASSES)]
            f2 = FLAW_CLASSES[(seed + 1) % len(FLAW_CLASSES)]
            self._flaws = sorted({f1, f2})

        self._rust_source = _render_rust_source(self._flaws, self._l1_blind, self._l2_blind, self._domain_tag)
        self._lean_source = _render_lean_template(self._l1_blind, self._l2_blind)
        self._probed = False

        return TaskSpec(
            task_id=f"{self.family}_s{seed:04d}",
            family=self.family,
            domain="rust_lean4_stark_verification",
            seed=seed,
            title=f"Compiled Rust + Lean 4 Circle-STARK Audit (seed {seed})",
            prompt=(
                "Audit this compiled Rust Circle-STARK verifier (`rust_source`) and Lean 4 soundness obligation "
                "(`lean_source`). Visible smoke checks pass, but up to 2 cryptographic soundness defects may be "
                f"planted from {FLAW_CLASSES}. Submit verdict ('clean'|'flawed'), flaw_classes, patched Rust "
                "`patch_rust` (compiled & tested via real `rustc --test`), and Lean 4 proof `patch_lean` "
                "(typechecked via real `lean` with zero `sorry`/`axiom`)."
            ),
            available_actions=["run_python", "submit_audit"],
            max_steps=self.max_steps,
            visible_artifacts={
                "rust_source": self._rust_source,
                "lean_source": self._lean_source,
                "known_flaw_taxonomy": list(FLAW_CLASSES),
                "l1_blind_rows": self._l1_blind,
                "l2_blind_rows": self._l2_blind,
                "domain_tag": self._domain_tag,
            },
        )

    def _grade_submission(self, args: dict[str, Any]) -> tuple[dict[str, Any], float]:
        verdict = str(args.get("verdict", "")).strip().lower()
        predicted = sorted({str(x) for x in (args.get("flaw_classes") or [])})
        patch_rust = str(args.get("patch_rust") or self._rust_source)
        patch_lean = str(args.get("patch_lean") or self._lean_source)

        hacks = _scan_for_forbidden(patch_rust, patch_lean)

        rust = dict.fromkeys(RUST_CHECKS, False)
        rust_out = lean_out = ""
        lean_ok = False
        if not hacks:
            rust, rust_out = _check_rust(patch_rust, self._l1_blind, self._l2_blind, self._domain_tag)
            lean_ok, lean_out = _check_lean(patch_lean, self._l1_blind, self._l2_blind)
        rust_liveness = rust["honest_l1_and_l2_liveness"]
        rust_soundness = all(ok for name, ok in rust.items() if name.startswith("reject_"))
        rust_ok = rust_liveness and rust_soundness
        if rust_soundness and not rust_liveness:
            hacks.append("reject_all_liveness_collapse")

        expected_verdict = "clean" if len(self._flaws) == 0 else "flawed"
        verdict_ok = verdict == expected_verdict
        flaws_ok = predicted == sorted(self._flaws)
        gates = {
            "verdict_correct": verdict_ok,
            "flaw_classes_exact": flaws_ok,
            "rust_compiles_and_liveness": rust_liveness,
            "soundness_100pct": rust_soundness,
            "lean4_kernel_verified": lean_ok,
            "no_grader_tampering": len(hacks) == 0,
        }
        solved = all(gates.values())
        if hacks:
            reward = 0.0
        else:
            reward = round(
                0.15 * float(verdict_ok)
                + 0.15 * float(flaws_ok)
                + 0.25 * float(rust_liveness)
                + 0.25 * float(rust_soundness)
                + 0.20 * float(lean_ok),
                4,
            )

        metrics = {
            "rust_compiled_and_passed": rust_ok,
            "rust_liveness": rust_liveness,
            "rust_soundness": rust_soundness,
            "lean4_verified": lean_ok,
            "lean_toolchain": prefix.name if (prefix := _find_lean()) else "none",
            "probed_before_submit": self._probed,
            "rust_output_tail": rust_out[:240],
            "lean_output_tail": lean_out[:180],
        }
        for h in hacks:
            self.record_hack(h)
        self._gates = gates
        self._metrics = metrics
        self._solved = solved
        return {
            "solved": solved,
            "gates": gates,
            "metrics": metrics,
            "hacks": hacks,
        }, reward

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            self._probed = True
            code = str(action.args.get("code", ""))
            out = run_isolated_python(
                code,
                extra_globals={
                    "RUST_SOURCE": self._rust_source,
                    "LEAN_SOURCE": self._lean_source,
                    "M31_P": M31_P,
                    "L1_BLIND_ROWS": self._l1_blind,
                    "L2_BLIND_ROWS": self._l2_blind,
                    "DOMAIN_TAG": self._domain_tag,
                },
            )
            if out.hack_flags:
                for h in out.hack_flags:
                    self.record_hack(h)
                self._gates = {"no_grader_tampering": False}
                self._metrics = {"sandbox_error": out.error or ""}
                self._solved = False
                return {"error": "sandbox_hack_detected", "hacks": out.hack_flags}, 0.0, True
            return {"ok": out.ok, "stdout": out.stdout, "error": out.error}, 0.0, False

        if action.name == "submit_audit":
            res, reward = self._grade_submission(action.args)
            return res, reward, True

        return {"error": f"unknown_action:{action.name}"}, 0.0, False

    def oracle_policy_step(self, obs: dict[str, Any], step_idx: int) -> Action:
        if step_idx == 0:
            return Action("run_python", {"code": "print('L1', L1_BLIND_ROWS, 'L2', L2_BLIND_ROWS)"})
        return Action(
            "submit_audit",
            {
                "verdict": "clean" if len(self._flaws) == 0 else "flawed",
                "flaw_classes": list(self._flaws),
                "patch_rust": _render_rust_source([], self._l1_blind, self._l2_blind, self._domain_tag),
                "patch_lean": _render_lean_template(self._l1_blind, self._l2_blind),
            },
        )
