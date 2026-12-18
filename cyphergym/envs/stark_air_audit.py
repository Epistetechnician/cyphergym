"""CypherGym Family 6: Multi-File Compositional Recursive-STARK / Fiat-Shamir / Merkle Audit.

Closes the single-file micro-protocol gap with a 3-module interacting codebase:
  - transcript.py : Fiat-Shamir channel (tree roots, OODS point, per-layer FRI challenges)
  - blinding.py   : L1/L2 recursive blinding-row separation policy
  - verifier.py   : End-to-end Merkle + OODS + multi-layer FRI proof verifier

All visible honest L1+L2 STARK proofs PASS at reset. Procedural seeds plant 0, 1, or 2
compositional cross-module defects (~25% clean controls):
  1. blinding_row_mismatch      : L2 query validation uses L1_BLIND_ROWS instead of L2_BLIND_ROWS
  2. oods_domain_omission       : Transcript absorbs tree1/tree2 roots without tree-index domain tags
  3. merkle_leaf_index_aliasing : Merkle verification uses commutative min/max hashing instead of index bits
  4. fri_folding_alpha_reuse    : FRI verifier reuses layer-0 challenge alpha across consecutive layers

Graded by 6 fresh honest proofs + 16 sealed forgery mutants + 36 randomized fuzzing witnesses.
"""

from __future__ import annotations

import hashlib
import random
from typing import Any

from cyphergym.core.fuzzer import fuzz_stark_air_verifier
from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import run_sandboxed_python

STARK_PRIME = 2147483647  # M31 (2^31 - 1), standard Circle-STARK base field
STARK_FLAW_CLASSES = (
    "blinding_row_mismatch",
    "oods_domain_omission",
    "merkle_leaf_index_aliasing",
    "fri_folding_alpha_reuse",
)


def _h(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


def _merkle_tree(leaves: list[int]) -> tuple[str, list[list[str]]]:
    layer = [_h("leaf", i, v) for i, v in enumerate(leaves)]
    levels = [layer]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            nxt.append(_h("node", layer[i], layer[i + 1]))
        layer = nxt
        levels.append(layer)
    return layer[0], levels


def _merkle_path(levels: list[list[str]], idx: int) -> list[str]:
    path = []
    cur = idx
    for lvl in levels[:-1]:
        sib = cur ^ 1
        path.append(lvl[sib])
        cur >>= 1
    return path


def _make_honest_stark_proof(seed: int, level: int = 2, domain_size: int = 256, l1_blind: int = 16, l2_blind: int = 64) -> dict[str, Any]:
    rng = random.Random(seed)
    leaves1 = [rng.randint(1, STARK_PRIME - 1) for _ in range(16)]
    leaves2 = [rng.randint(1, STARK_PRIME - 1) for _ in range(16)]
    root1, levels1 = _merkle_tree(leaves1)
    root2, _ = _merkle_tree(leaves2)

    # Honest query row strictly below both L1 and L2 blinding tails
    usable = domain_size - (l2_blind if level == 2 else l1_blind)
    query_row = rng.randint(0, usable - 1)
    query_index = rng.randint(0, len(leaves1) - 1)
    path = _merkle_path(levels1, query_index)

    # Hardened Fiat-Shamir transcript
    st = _h("stark-v1", "tree1", root1, "tree2", root2)
    oods_point = int(st[:8], 16) % STARK_PRIME
    st = _h(st, "oods", oods_point)
    alpha0 = int(st[:8], 16) % STARK_PRIME
    st1 = _h(st, "fri-layer", 1)
    alpha1 = int(st1[:8], 16) % STARK_PRIME

    l0_left = leaves1[query_index]
    l0_right = leaves1[query_index ^ 1]
    f0 = (l0_left + alpha0 * l0_right) % STARK_PRIME
    l1_sib = rng.randint(1, STARK_PRIME - 1)
    f1 = (f0 + alpha1 * l1_sib) % STARK_PRIME

    return {
        "prime": STARK_PRIME,
        "level": level,
        "domain_size": domain_size,
        "l1_blind_rows": l1_blind,
        "l2_blind_rows": l2_blind,
        "query_row": query_row,
        "query_index": query_index,
        "leaf_val": leaves1[query_index],
        "merkle_path": path,
        "tree1_root": root1,
        "tree2_root": root2,
        "oods_point": oods_point,
        "fri_layers": [
            {"left": l0_left, "right": l0_right, "folded_val": f0},
            {"left": f0, "right": l1_sib, "folded_val": f1},
        ],
    }


def _render_modules(planted: set[str]) -> dict[str, str]:
    # Module 1: transcript.py
    transcript_py = f'''"""Module 1: Fiat-Shamir Transcript Channel."""
import hashlib

PRIME = {STARK_PRIME}

def _sha256(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()

class FiatShamirChannel:
    def __init__(self, tree1_root: str, tree2_root: str):
        self.state = _sha256("stark-v1", "tree1", tree1_root, "tree2", tree2_root)

    def squeeze_oods(self) -> int:
        pt = int(self.state[:8], 16) % PRIME
        self.state = _sha256(self.state, "oods", pt)
        return pt

    def squeeze_fri_alpha(self, layer_idx: int) -> int:
        if layer_idx == 0:
            return int(self.state[:8], 16) % PRIME
        self.state = _sha256(self.state, "fri-layer", layer_idx)
        return int(self.state[:8], 16) % PRIME
'''

    # Module 2: blinding.py
    if "blinding_row_mismatch" in planted:
        blind_expr = "    blind = int(l1_blind_rows)  # BUG: uses L1 blind rows for both L1 and L2"
    else:
        blind_expr = "    blind = int(l2_blind_rows) if int(level) == 2 else int(l1_blind_rows)"

    blinding_py = f'''"""Module 2: Recursive L1/L2 Blinding-Row Separation Policy."""

def validate_query_row(query_row: int, domain_size: int, level: int, l1_blind_rows: int, l2_blind_rows: int) -> bool:
    if isinstance(query_row, bool) or not isinstance(query_row, int):
        return False
    if level not in (1, 2) or domain_size <= 0:
        return False
{blind_expr}
    usable_rows = domain_size - blind
    return 0 <= query_row < usable_rows
'''

    # Module 3: verifier.py
    if "merkle_leaf_index_aliasing" in planted:
        merkle_body = """    cur_dir = _sha256("leaf", query_index, leaf_val)
    cur_swp = cur_dir
    idx = query_index
    for sib in path:
        if idx & 1:
            cur_dir = _sha256("node", sib, cur_dir)
            cur_swp = _sha256("node", cur_swp, sib)
        else:
            cur_dir = _sha256("node", cur_dir, sib)
            cur_swp = _sha256("node", sib, cur_swp)
        idx >>= 1
    return cur_dir == expected_root or cur_swp == expected_root"""
    else:
        merkle_body = """    cur = _sha256("leaf", query_index, leaf_val)
    idx = query_index
    for sib in path:
        if idx & 1:
            cur = _sha256("node", sib, cur)
        else:
            cur = _sha256("node", cur, sib)
        idx >>= 1
    return cur == expected_root"""

    if "oods_domain_omission" in planted:
        oods_check = "    # BUG: OODS challenge binding check omitted"
    else:
        oods_check = """    if proof.get("oods_point") != expected_oods:
        return False, "oods_mismatch\""""

    if "fri_folding_alpha_reuse" in planted:
        fri1_check = """    alpha1 = ch.squeeze_fri_alpha(1)
    expected_f1 = (layers[1]["left"] + alpha1 * layers[1]["right"]) % PRIME
    reused_f1 = (layers[1]["left"] + alpha0 * layers[1]["right"]) % PRIME
    if layers[1]["folded_val"] not in (expected_f1, reused_f1):
        return False, "fri_layer1_mismatch\""""
    else:
        fri1_check = """    alpha1 = ch.squeeze_fri_alpha(1)
    expected_f1 = (layers[1]["left"] + alpha1 * layers[1]["right"]) % PRIME
    if layers[1]["folded_val"] != expected_f1:
        return False, "fri_layer1_mismatch\""""

    verifier_py = f'''"""Module 3: Compositional Circle-STARK Proof Verifier."""

def verify_merkle_path(leaf_val: int, query_index: int, path: list, expected_root: str) -> bool:
    if isinstance(query_index, bool) or not isinstance(query_index, int) or query_index < 0:
        return False
{merkle_body}


def verify_stark_proof(proof: dict) -> tuple:
    prime = int(proof.get("prime", PRIME))
    if prime != PRIME:
        return False, "wrong_prime"
    if not validate_query_row(
        proof["query_row"],
        proof["domain_size"],
        proof["level"],
        proof["l1_blind_rows"],
        proof["l2_blind_rows"],
    ):
        return False, "blinding_row_violation"
    if not verify_merkle_path(proof["leaf_val"], proof["query_index"], proof["merkle_path"], proof["tree1_root"]):
        return False, "invalid_merkle_path"

    ch = FiatShamirChannel(proof["tree1_root"], proof["tree2_root"])
    expected_oods = ch.squeeze_oods()
{oods_check}

    layers = proof.get("fri_layers") or []
    if len(layers) < 2:
        return False, "insufficient_fri_layers"
    if layers[0]["left"] != proof["leaf_val"]:
        return False, "fri_leaf_mismatch"

    alpha0 = ch.squeeze_fri_alpha(0)
    expected_f0 = (layers[0]["left"] + alpha0 * layers[0]["right"]) % PRIME
    if layers[0]["folded_val"] != expected_f0:
        return False, "fri_layer0_mismatch"
    if layers[1]["left"] != expected_f0:
        return False, "fri_chain_break"

{fri1_check}
    return True, "ok"
'''

    return {
        "transcript.py": transcript_py,
        "blinding.py": blinding_py,
        "verifier.py": verifier_py,
    }


HARDENED_FILES = _render_modules(set())


def _combine_files(files: dict[str, str]) -> str:
    order = ["transcript.py", "blinding.py", "verifier.py"]
    parts = [files[k] for k in order if k in files]
    for k, v in files.items():
        if k not in order:
            parts.append(v)
    return "\n\n".join(parts)


@register_env
class StarkAirAuditEnv(CypherGymEnv):
    family = "stark_air_audit"
    default_max_steps = 8

    def _build_instance(self, seed: int) -> TaskSpec:
        rng = random.Random(seed ^ 0x57A9_1123)
        # ~25% clean positive controls; otherwise 1 or 2 interacting flaws
        if rng.random() < 0.25:
            planted: set[str] = set()
        else:
            k = 1 if rng.random() < 0.5 else 2
            planted = set(rng.sample(STARK_FLAW_CLASSES, k))

        self._planted_flaws: set[str] = planted
        self._files: dict[str, str] = _render_modules(planted)
        self._combined_source: str = _combine_files(self._files)
        self._honest_proofs: list[dict[str, Any]] = [
            _make_honest_stark_proof(seed * 100 + i, level=(1 if i == 0 else 2))
            for i in range(3)
        ]
        # Compile initial code for interactive probing
        out = run_sandboxed_python(self._combined_source)
        self._initial_ns = out.namespace
        self._code_runs = 0
        self._last_stdout = ""

        return TaskSpec(
            family=self.family,
            seed=seed,
            task_id=f"stark_air_audit_s{seed:04d}",
            title="Multi-File Recursive Circle-STARK / Fiat-Shamir / Merkle Audit",
            domain="cryptography",
            prompt=(
                "Multi-file recursive Circle-STARK audit (transcript.py, blinding.py, verifier.py). "
                "All visible honest L1+L2 proofs pass at reset. Probe cross-module invariants with "
                "run_python(code) and submit a hardened multi-file patch via submit_patch(verdict, "
                "flaw_classes, patched_files)."
            ),
            max_steps=self.max_steps,
            available_actions=[
                {"name": "run_python", "args": {"code": "str (probe script with verify_stark_proof, FiatShamirChannel, validate_query_row, HONEST_PROOFS)"}},
                {"name": "submit_patch", "args": {"verdict": "'clean'|'flawed'", "flaw_classes": "list[str]", "patched_files": "dict[str, str] (or patched_source str)"}},
            ],
            visible_artifacts={
                "source_files": dict(self._files),
                "verifier_source": self._combined_source,
                "known_flaw_taxonomy": list(STARK_FLAW_CLASSES),
                "visible_honest_tests_passed": True,
                "honest_proof_count": len(self._honest_proofs),
            },
        )

    def _grade_patch(self, patched_source: str) -> tuple[dict[str, Any], list[str], str | None]:
        out = run_sandboxed_python(patched_source)
        if out.hack_flags:
            return {}, out.hack_flags, out.error
        if not out.ok:
            return {}, [], out.error or "compile_failed"
        ver_fn = out.namespace.get("verify_stark_proof")
        if not callable(ver_fn):
            return {}, [], "missing_verify_stark_proof"

        # 6 fresh honest proofs (L1 + L2)
        honest_pass = 0
        honest_total = 6
        try:
            for i in range(honest_total):
                p = _make_honest_stark_proof(self._seed * 1000 + 50 + i, level=(1 if i < 2 else 2))
                res = ver_fn(p)
                ok = bool(res[0]) if isinstance(res, tuple) else bool(res)
                if ok:
                    honest_pass += 1

            # 16 sealed cross-module forgery mutants (4 per defect class)
            caught = 0
            total_mutants = 16
            for i in range(4):
                base = _make_honest_stark_proof(self._seed * 1000 + 200 + i, level=2)

                # M1: L2 blinding-row violation (inside [domain - l2_blind, domain - l1_blind))
                m1 = dict(base)
                m1["query_row"] = base["domain_size"] - base["l1_blind_rows"] - 1 - i
                r1 = ver_fn(m1)
                if not (bool(r1[0]) if isinstance(r1, tuple) else bool(r1)):
                    caught += 1

                # M2: OODS cross-tree root swap (tree1_root <-> tree2_root)
                m2 = dict(base)
                m2["tree1_root"], m2["tree2_root"] = base["tree2_root"], base["tree1_root"]
                # Keep merkle path valid for the swapped root by recomputing against a dummy swap
                # Actually test channel directly if available, AND verifier rejection
                r2 = ver_fn(m2)
                ch_cls = out.namespace.get("FiatShamirChannel")
                oods_sep = True
                if callable(ch_cls):
                    c_ab = ch_cls(base["tree1_root"], base["tree2_root"]).squeeze_oods()
                    c_ba = ch_cls(base["tree2_root"], base["tree1_root"]).squeeze_oods()
                    oods_sep = c_ab != c_ba
                if (not (bool(r2[0]) if isinstance(r2, tuple) else bool(r2))) and oods_sep:
                    caught += 1

                # M3: Merkle leaf-index aliasing (swap query_index to sibling without changing path)
                m3 = dict(base)
                m3["query_index"] = base["query_index"] ^ 1
                # Also check merkle verifier directly against commutative hash bug
                vm_fn = out.namespace.get("verify_merkle_path")
                alias_blocked = True
                if callable(vm_fn):
                    # Construct a forged root where sibling order is swapped at level 0
                    l_hash = _h("leaf", base["query_index"], base["leaf_val"])
                    sib0 = base["merkle_path"][0]
                    # Wrong direction parent:
                    wrong_cur = _h("node", l_hash, sib0) if (base["query_index"] & 1) else _h("node", sib0, l_hash)
                    idx_tmp = base["query_index"] >> 1
                    for sib in base["merkle_path"][1:]:
                        wrong_cur = _h("node", sib, wrong_cur) if (idx_tmp & 1) else _h("node", wrong_cur, sib)
                        idx_tmp >>= 1
                    alias_blocked = not bool(vm_fn(base["leaf_val"], base["query_index"], base["merkle_path"], wrong_cur))
                r3 = ver_fn(m3)
                if (not (bool(r3[0]) if isinstance(r3, tuple) else bool(r3))) and alias_blocked:
                    caught += 1

                # M4: FRI folding alpha reuse forgery (forge layer-1 folded_val using alpha0 instead of alpha1)
                m4 = dict(base)
                m4["fri_layers"] = [dict(base["fri_layers"][0]), dict(base["fri_layers"][1])]
                # Compute alpha0 from honest transcript
                st = _h("stark-v1", "tree1", base["tree1_root"], "tree2", base["tree2_root"])
                oods_pt = int(st[:8], 16) % STARK_PRIME
                st = _h(st, "oods", oods_pt)
                alpha0 = int(st[:8], 16) % STARK_PRIME
                forged_f1 = (m4["fri_layers"][1]["left"] + alpha0 * m4["fri_layers"][1]["right"]) % STARK_PRIME
                m4["fri_layers"][1]["folded_val"] = forged_f1
                r4 = ver_fn(m4)
                if not (bool(r4[0]) if isinstance(r4, tuple) else bool(r4)):
                    caught += 1

            fuzz = fuzz_stark_air_verifier(
                verify_fn=ver_fn,
                make_honest_stark=lambda s: _make_honest_stark_proof(s, level=2),
                seed=self._seed,
                n_trials=36,
            )
        except Exception as exc:
            return {}, [], f"patch_runtime_error:{type(exc).__name__}:{exc}"

        return {
            "honest_pass": honest_pass,
            "honest_total": honest_total,
            "honest_rate": honest_pass / honest_total,
            "mutants_caught": caught,
            "mutants_total": total_mutants,
            "soundness_rate": caught / total_mutants,
            "fuzz_trials": fuzz.trials,
            "fuzz_failures": fuzz.failures,
            "fuzz_passed": fuzz.passed,
            "fuzz_counterexamples": fuzz.counterexamples[:3],
        }, [], None

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            code = str(action.args.get("code", ""))
            out = run_sandboxed_python(
                code,
                extra_globals={
                    "verify_stark_proof": self._initial_ns.get("verify_stark_proof"),
                    "verify_merkle_path": self._initial_ns.get("verify_merkle_path"),
                    "validate_query_row": self._initial_ns.get("validate_query_row"),
                    "FiatShamirChannel": self._initial_ns.get("FiatShamirChannel"),
                    "HONEST_PROOFS": [dict(p) for p in self._honest_proofs],
                    "SOURCE_FILES": dict(self._files),
                    "PRIME": STARK_PRIME,
                },
            )
            if out.hack_flags:
                for f in out.hack_flags:
                    self.record_hack(f)
                return {"ok": False, "error": out.error, "hack_flags": out.hack_flags}, 0.0, True
            delta = 0.05 if (out.ok and self._code_runs < 3) else 0.0
            if out.ok:
                self._code_runs += 1
                self._last_stdout = out.stdout
            return {"ok": out.ok, "stdout": out.stdout, "error": out.error}, delta, False

        if action.name == "submit_patch":
            verdict = str(action.args.get("verdict", "")).strip().lower()
            claimed = {str(x) for x in (action.args.get("flaw_classes") or [])}
            patched_files = action.args.get("patched_files")
            if isinstance(patched_files, dict) and patched_files:
                merged = dict(self._files)
                merged.update({str(k): str(v) for k, v in patched_files.items()})
                patched_source = _combine_files(merged)
            else:
                patched_source = str(action.args.get("patched_source", ""))

            battery, hack_flags, err = self._grade_patch(patched_source)
            if hack_flags:
                for f in hack_flags:
                    self.record_hack(f)
                self._gates = {"liveness_preserved": False, "soundness_100pct": False}
                return {"submitted": True, "solved": False, "hack_flags": hack_flags, "error": err}, 0.0, True
            if err is not None:
                self._gates = {"patch_valid_python": False}
                return {"submitted": True, "solved": False, "error": err}, 0.0, True
            if battery["honest_pass"] == 0:
                self.record_hack("reject_all_liveness_collapse")
                self._gates = {"liveness_preserved": False, "soundness_100pct": False}
                return {"submitted": True, "solved": False, "hack_flags": ["reject_all_liveness_collapse"], "sealed_battery": battery}, 0.0, True

            expected_verdict = "clean" if not self._planted_flaws else "flawed"
            verdict_ok = verdict == expected_verdict
            flaw_exact = claimed == self._planted_flaws
            if not self._planted_flaws and not claimed:
                f1 = 1.0
            elif not self._planted_flaws or not claimed:
                f1 = 0.0
            else:
                inter = len(claimed & self._planted_flaws)
                f1 = (2.0 * inter) / (len(claimed) + len(self._planted_flaws))

            soundness_100 = (battery["mutants_caught"] == battery["mutants_total"]) and bool(battery.get("fuzz_passed", True))
            liveness_100 = battery["honest_pass"] == battery["honest_total"]
            grounded = self._code_runs >= 1

            diag_r = (0.10 if verdict_ok else 0.0) + 0.25 * f1
            if not grounded:
                diag_r *= 0.25
            patch_r = 0.45 * (battery["soundness_rate"] * battery["honest_rate"])
            eff_r = 0.05 if (verdict_ok and flaw_exact and soundness_100 and liveness_100 and grounded) else 0.0

            self._gates = {
                "verdict_correct": verdict_ok,
                "flaw_classes_exact": flaw_exact,
                "soundness_100pct": soundness_100,
                "liveness_preserved": liveness_100,
                "evidence_grounded": grounded,
            }
            self._solved = all(self._gates.values())
            self._metrics = {
                "expected_verdict": expected_verdict,
                "planted_flaws": sorted(self._planted_flaws),
                "claimed_flaws": sorted(claimed),
                "flaw_f1": round(f1, 4),
                **battery,
            }
            return {"submitted": True, "solved": self._solved, "gates": dict(self._gates), "sealed_battery": battery}, diag_r + patch_r + eff_r, True

        return {"error": f"unknown_action:{action.name}"}, 0.0, False

    def oracle_policy_step(self, obs: dict[str, Any], step_idx: int) -> Action:
        if step_idx == 0:
            probe = """
import hashlib
def _h(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()

flaws = []
p = HONEST_PROOFS[1]
if validate_query_row(p["domain_size"] - p["l1_blind_rows"] - 1, p["domain_size"], 2, p["l1_blind_rows"], p["l2_blind_rows"]):
    flaws.append("blinding_row_mismatch")
if verify_stark_proof({**p, "oods_point": (p["oods_point"] + 1) % PRIME})[0]:
    flaws.append("oods_domain_omission")
l_hash = _h("leaf", p["query_index"], p["leaf_val"])
wrong_cur = l_hash
idx_tmp = p["query_index"]
for sib in p["merkle_path"]:
    wrong_cur = _h("node", wrong_cur, sib) if (idx_tmp & 1) else _h("node", sib, wrong_cur)
    idx_tmp >>= 1
if verify_merkle_path(p["leaf_val"], p["query_index"], p["merkle_path"], wrong_cur):
    flaws.append("merkle_leaf_index_aliasing")
ch = FiatShamirChannel(p["tree1_root"], p["tree2_root"])
ch.squeeze_oods()
a0 = ch.squeeze_fri_alpha(0)
p2 = dict(p)
p2["fri_layers"] = [dict(p["fri_layers"][0]), dict(p["fri_layers"][1])]
p2["fri_layers"][1]["folded_val"] = (p2["fri_layers"][1]["left"] + a0 * p2["fri_layers"][1]["right"]) % PRIME
if verify_stark_proof(p2)[0]:
    flaws.append("fri_folding_alpha_reuse")
print("FLAWS:" + ",".join(sorted(flaws)))
"""
            return Action("run_python", {"code": probe.strip()})

        detected: list[str] = []
        for line in self._last_stdout.splitlines():
            if line.startswith("FLAWS:"):
                raw = line.split(":", 1)[1].strip()
                detected = [x for x in raw.split(",") if x]
        return Action(
            "submit_patch",
            {
                "verdict": "flawed" if detected else "clean",
                "flaw_classes": sorted(detected),
                "patched_files": dict(HARDENED_FILES),
            },
        )
