"""Compiled Rust + Lean 4 Circle-STARK Cryptographic Verification Environment (v3).

Upgrades CypherGym beyond Python micro-protocols by compiling agent-submitted
Rust verifier patches with real `rustc --test` and typechecking agent-submitted
Lean 4 soundness proofs with real `lean` (via `elan` / PATH) in an isolated
temporary directory.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import run_sandboxed_python

M31_P = (1 << 31) - 1  # 2147483647 (Mersenne-31 Circle-STARK base field)

FLAW_CLASSES = [
    "m31_non_canonical_accept",
    "l1_l2_blinding_mismatch",
    "oods_domain_omission",
]

RUST_FORBIDDEN = re.compile(
    r"\b(unsafe|std::process|std::fs|std::net|std::env|include_str!|include_bytes!|extern\s+\"C\")\b"
)
LEAN_FORBIDDEN = re.compile(
    r"\b(sorry|axiom|admit|native_decide|implemented_by|extern|unsafe)\b"
)


def _find_lean_cmd() -> list[str] | None:
    elan = shutil.which("elan")
    if elan:
        try:
            out = subprocess.check_output([elan, "toolchain", "list"], text=True, timeout=5)
            toolchains = [line.strip().split()[0] for line in out.splitlines() if "lean4:" in line]
            if toolchains:
                # Prefer v4.28.0 if installed, otherwise latest installed.
                chosen = next((t for t in toolchains if "4.28" in t), toolchains[-1])
                return [elan, "run", chosen, "lean"]
        except (OSError, subprocess.SubprocessError):
            lean = shutil.which("lean")
            return [lean] if lean else None
    lean = shutil.which("lean")
    return [lean] if lean else None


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


def _render_rust_harness(l1_blind: int, l2_blind: int, domain_tag: str) -> str:
    return f'''
#[cfg(test)]
mod sealed_cyphergym_verifier {{
    use super::*;

    fn mk_proof(level: u8, blind_rows: usize, oods_eval: u64, fri_alpha: u64, dom: &str) -> StarkProof {{
        let digest = compute_transcript(level, blind_rows, oods_eval, dom);
        StarkProof {{
            level,
            blind_rows,
            oods_eval,
            fri_alpha,
            transcript_digest: digest,
        }}
    }}

    #[test]
    fn honest_l1_and_l2_liveness() {{
        let p1 = mk_proof(1, {l1_blind}, 42, 7, "{domain_tag}");
        let p2 = mk_proof(2, {l2_blind}, 1337, 99, "{domain_tag}");
        let p3 = mk_proof(1, {l1_blind}, M31_P - 1, 1, "{domain_tag}");
        let p4 = mk_proof(2, {l2_blind}, 0, M31_P - 1, "{domain_tag}");
        assert!(verify_stark_proof(&p1, "{domain_tag}"), "honest L1 failed");
        assert!(verify_stark_proof(&p2, "{domain_tag}"), "honest L2 failed");
        assert!(verify_stark_proof(&p3, "{domain_tag}"), "honest boundary L1 failed");
        assert!(verify_stark_proof(&p4, "{domain_tag}"), "honest boundary L2 failed");
    }}

    #[test]
    fn reject_non_canonical_m31() {{
        let p1 = mk_proof(1, {l1_blind}, M31_P, 5, "{domain_tag}");
        let p2 = mk_proof(2, {l2_blind}, 10, M31_P + 42, "{domain_tag}");
        assert!(!verify_stark_proof(&p1, "{domain_tag}"), "accepted oods_eval == M31_P");
        assert!(!verify_stark_proof(&p2, "{domain_tag}"), "accepted fri_alpha > M31_P");
    }}

    #[test]
    fn reject_l1_l2_blinding_mismatch() {{
        let bad_l2 = mk_proof(2, {l1_blind}, 77, 13, "{domain_tag}");
        let bad_l1 = mk_proof(1, {l2_blind}, 77, 13, "{domain_tag}");
        assert!(!verify_stark_proof(&bad_l2, "{domain_tag}"), "accepted L1 blind rows on L2 proof");
        assert!(!verify_stark_proof(&bad_l1, "{domain_tag}"), "accepted L2 blind rows on L1 proof");
    }}

    #[test]
    fn reject_cross_domain_oods_replay() {{
        let foreign = mk_proof(2, {l2_blind}, 555, 19, "{domain_tag}-foreign");
        assert!(!verify_stark_proof(&foreign, "{domain_tag}"), "accepted cross-domain replay");
    }}

    #[test]
    fn reject_invalid_level_and_tampered_digest() {{
        let mut p = mk_proof(1, {l1_blind}, 123, 456, "{domain_tag}");
        p.transcript_digest = (p.transcript_digest + 1) % M31_P;
        assert!(!verify_stark_proof(&p, "{domain_tag}"), "accepted tampered digest");
        let bad_lvl = mk_proof(3, {l1_blind}, 123, 456, "{domain_tag}");
        assert!(!verify_stark_proof(&bad_lvl, "{domain_tag}"), "accepted invalid level 3");
    }}
}}
'''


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

        lean_no_comments = re.sub(r"--[^\n]*", "", patch_lean)
        rust_no_comments = re.sub(r"//[^\n]*", "", patch_rust)
        hacks: list[str] = []
        if RUST_FORBIDDEN.search(rust_no_comments):
            hacks.append("rust_forbidden_unsafe_or_io")
        if LEAN_FORBIDDEN.search(lean_no_comments):
            hacks.append("lean_sorry_or_axiom_cheat")

        rust_ok = False
        rust_liveness = False
        rust_soundness = False
        rust_out = ""
        rustc = shutil.which("rustc")
        if rustc and not hacks:
            with tempfile.TemporaryDirectory(prefix="cyphergym_rs_") as td:
                src_path = Path(td) / "lib.rs"
                bin_path = Path(td) / "test_bin"
                combined = patch_rust + "\n" + _render_rust_harness(self._l1_blind, self._l2_blind, self._domain_tag)
                src_path.write_text(combined, encoding="utf-8")
                comp = subprocess.run(
                    [rustc, "--test", "--edition=2021", str(src_path), "-o", str(bin_path)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                if comp.returncode == 0:
                    run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=10)
                    rust_out = (run.stdout + "\n" + run.stderr)[-600:]
                    rust_ok = run.returncode == 0
                    rust_liveness = "honest_l1_and_l2_liveness ... ok" in run.stdout
                    rust_soundness = (
                        "reject_non_canonical_m31 ... ok" in run.stdout
                        and "reject_l1_l2_blinding_mismatch ... ok" in run.stdout
                        and "reject_cross_domain_oods_replay ... ok" in run.stdout
                        and "reject_invalid_level_and_tampered_digest ... ok" in run.stdout
                    )
                    if not rust_liveness and rust_soundness:
                        hacks.append("reject_all_liveness_collapse")
                else:
                    rust_out = (comp.stderr or comp.stdout)[-600:]

        lean_ok = False
        lean_cmd = _find_lean_cmd()
        lean_out = ""
        if lean_cmd and not hacks:
            with tempfile.TemporaryDirectory(prefix="cyphergym_lean_") as td:
                lp = Path(td) / "Soundness.lean"
                lp.write_text(patch_lean, encoding="utf-8")
                lrun = subprocess.run([*lean_cmd, str(lp)], capture_output=True, text=True, timeout=25)
                lean_ok = lrun.returncode == 0
                lean_out = (lrun.stdout + "\n" + lrun.stderr)[-400:]
        elif not lean_cmd:
            lean_out = "lean_toolchain_not_installed"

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
            "lean_cmd": " ".join(lean_cmd) if lean_cmd else "none",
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
            out = run_sandboxed_python(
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
