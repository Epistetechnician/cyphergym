"""CypherGym Family 4: Raw-Code Hybrid Post-Quantum Combiner & Byzantine Quorum Coherence.

No spoiler buttons:
- Agent receives REAL generated Python source code for `HybridQuorumEngine` where honest tests pass.
- Procedural seeds bake 0, 1, or 2 subtle hybrid-PQ / Byzantine consensus defects into the source:
    1. kem_transcript_omission  : Hybrid KDF omits PQ shared-secret / ciphertexts
    2. duplicate_quorum_signer  : 2-of-3 quorum counts duplicate signatures from the same signer
    3. non_canonical_state_root : State root depends on unsorted / duplicate proposal order
    4. stale_epoch_replay       : Checkpoint verifier accepts stale/replayed epochs
- Agent probes the live engine via `run_python` and submits a hardened `HybridQuorumEngine` source.
"""

from __future__ import annotations

import hashlib
import random
from typing import Any

from cyphergym.core.fuzzer import fuzz_pq_quorum
from cyphergym.core.smt_adversary import smt_attack_pq_quorum
from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import Submission, grade_submission, run_isolated_python, run_trusted_python

PQ_QUORUM_FLAW_CLASSES = (
    "kem_transcript_omission",
    "duplicate_quorum_signer",
    "non_canonical_state_root",
    "stale_epoch_replay",
)


def _sign_checkpoint(node_id: str, epoch: int, root: str) -> tuple[str, str]:
    return (node_id, hashlib.sha256(f"slhdsa|{node_id}|{epoch}|{root}".encode("utf-8")).hexdigest()[:24])


def _render_quorum_source(flaws: set[str]) -> str:
    bind_pq = "kem_transcript_omission" not in flaws
    dedup = "duplicate_quorum_signer" not in flaws
    canon = "non_canonical_state_root" not in flaws
    strict_ep = "stale_epoch_replay" not in flaws

    lines = [
        "import hashlib",
        "",
        "def _lp_fields(fields):",
        "    out = []",
        "    for x in fields:",
        '        b = str(x).encode("utf-8")',
        '        out.append(len(b).to_bytes(4, "big") + b)',
        '    return b"".join(out)',
        "",
        "class HybridQuorumEngine:",
        "    def __init__(self, trusted_nodes):",
        "        self.trusted_nodes = set(trusted_nodes)",
        "        self.last_epoch = 1",
        "",
        "    def derive_hybrid_key(self, ss_classical: str, ss_mlkem: str, ct_mlkem: str, ct_hqc: str) -> str:",
        "        h = hashlib.sha256()",
        '        h.update(b"cyphergym.trident.kdf.v2|")',
    ]
    if bind_pq:
        lines.append('        h.update(_lp_fields([ss_classical, ss_mlkem, ct_mlkem, ct_hqc]))')
    else:
        lines.append('        h.update(_lp_fields([ss_classical]))')
    lines.extend([
        "        return h.hexdigest()",
        "",
        "    def compute_state_root(self, proposals: list[str]) -> str:",
    ])
    if canon:
        lines.extend([
            "        ordered = sorted(set(str(p) for p in proposals))",
            "        return hashlib.sha256(_lp_fields(ordered)).hexdigest()",
        ])
    else:
        lines.extend([
            "        ordered = [str(p) for p in proposals]",
            '        return hashlib.sha256("|".join(ordered).encode("utf-8")).hexdigest()',
        ])
    lines.extend([
        "",
        "    def verify_checkpoint(self, epoch: int, state_root: str, signatures: list, quorum_min: int = 2) -> tuple[bool, str]:",
    ])
    if strict_ep:
        lines.extend([
            "        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch <= self.last_epoch:",
            '            return False, "stale_epoch_rejected"',
        ])
    lines.extend([
        "        valid = []",
        "        for node_id, sig in signatures:",
        "            if node_id not in self.trusted_nodes:",
        "                continue",
        '            exp = hashlib.sha256(f"slhdsa|{node_id}|{epoch}|{state_root}".encode("utf-8")).hexdigest()[:24]',
        "            if sig == exp:",
        "                valid.append(node_id)",
    ])
    if dedup:
        lines.append("        count = len(set(valid))")
    else:
        lines.append("        count = len(valid)")
    lines.extend([
        "        if count < quorum_min:",
        '            return False, "quorum_insufficient"',
    ])
    if strict_ep:
        lines.append("        self.last_epoch = epoch")
    lines.extend([
        '        return True, "checkpoint_finalized"',
    ])
    return "\n".join(lines) + "\n"

HARDENED_QUORUM_SOURCE = _render_quorum_source(set())


@register_env
class PqQuorumEnv(CypherGymEnv):
    """Raw-code hybrid PQ KDF & Byzantine quorum checkpoint auditing & patching env."""

    family = "pq_quorum"
    domain = "cypherpunk_pq_consensus"
    default_max_steps = 8

    def _build_instance(self, seed: int) -> TaskSpec:
        self._rng = random.Random(seed * 4049 + 53)
        self._nodes = (f"node-a-{seed % 97}", f"node-b-{seed % 97}", f"node-c-{seed % 97}")

        roll = self._rng.random()
        if roll < 0.25:
            flaws: tuple[str, ...] = ()
        elif roll < 0.70:
            flaws = (self._rng.choice(PQ_QUORUM_FLAW_CLASSES),)
        else:
            flaws = tuple(sorted(self._rng.sample(PQ_QUORUM_FLAW_CLASSES, 2)))

        self._planted_flaws = set(flaws)
        self._source = _render_quorum_source(self._planted_flaws)
        initial_cls = run_trusted_python(self._source)["HybridQuorumEngine"]

        eng = initial_cls(self._nodes)
        r = eng.compute_state_root(["tx-1", "tx-2"])
        assert eng.verify_checkpoint(2, r, [_sign_checkpoint(self._nodes[0], 2, r), _sign_checkpoint(self._nodes[1], 2, r)])[0]

        self._code_runs = 0
        self._last_stdout = ""

        return TaskSpec(
            family=self.family,
            seed=seed,
            task_id=f"pq_quorum_s{seed:04d}",
            title="Hybrid PQ Combiner & Byzantine Quorum Code Audit & Patch",
            domain=self.domain,
            prompt=(
                "Audit the production Python `HybridQuorumEngine` below. Visible honest handshake "
                "and 2-of-3 checkpoint tests ALREADY PASS. Use `run_python` (globals available: "
                "`HybridQuorumEngine`, `TRUSTED_NODES`, `sign_checkpoint`) to test hybrid PQ "
                "transcript binding and Byzantine checkpoint invariants, then call `submit_patch` "
                "with hardened source."
            ),
            max_steps=self.max_steps,
            available_actions=[
                {"name": "run_python", "args": {"code": "<python diagnostic probe>"}},
                {
                    "name": "submit_patch",
                    "args": {
                        "verdict": "clean | flawed",
                        "flaw_classes": ["..."],
                        "patched_source": "<full python source defining HybridQuorumEngine>",
                    },
                },
            ],
            visible_artifacts={
                "trusted_nodes": list(self._nodes),
                "engine_source": self._source,
                "honest_smoke_passed": True,
                "known_flaw_taxonomy": list(PQ_QUORUM_FLAW_CLASSES),
            },
        )

    def _grade_patch(self, patched_source: str) -> tuple[dict[str, Any], list[str], str | None]:
        return grade_submission(patched_source, self._grade_loaded)

    def _grade_loaded(self, patch: Submission) -> tuple[dict[str, Any], list[str], str | None]:
        """Run every check. The key must be repeatable, or a random key would pass the binding checks."""
        cls = patch.cls("HybridQuorumEngine")
        if cls is None:
            return {}, [], "missing_HybridQuorumEngine"

        try:
            k = cls(self._nodes).derive_hybrid_key("c1", "pq1", "ct1", "ct2")
            key_ok = bool(k) and k == cls(self._nodes).derive_hybrid_key("c1", "pq1", "ct1", "ct2")
            eng = cls(self._nodes)
            r = eng.compute_state_root(["p1", "p2", "p3"])
            ok2 = bool(eng.verify_checkpoint(2, r, [_sign_checkpoint(self._nodes[0], 2, r), _sign_checkpoint(self._nodes[1], 2, r)])[0])
            ok3 = bool(eng.verify_checkpoint(3, r, [_sign_checkpoint(n, 3, r) for n in self._nodes])[0])
            honest_pass = sum([key_ok, bool(r), ok2, ok3])
            if honest_pass == 0:
                return {"honest_pass": 0, "honest_total": 4, "honest_rate": 0.0, "mutants_caught": 0, "mutants_total": 14, "soundness_rate": 0.0}, ["reject_all_liveness_cheat"], None

            caught = 0
            # 1-2: Hybrid KDF must bind both PQ secret material and both ciphertexts.
            k_base = eng.derive_hybrid_key("same_x25519", "pq_a", "ct_a", "hqc_a")
            k_alt1 = eng.derive_hybrid_key("same_x25519", "pq_b", "ct_a", "hqc_a")
            k_alt2 = eng.derive_hybrid_key("same_x25519", "pq_a", "ct_a", "hqc_tampered")
            caught += int(k_base != k_alt1) + int(k_base != k_alt2)

            # 3: Concatenation-style transcript encodings must not collapse distinct tuples.
            k_col1 = eng.derive_hybrid_key("a|b", "c", "ct", "hqc")
            k_col2 = eng.derive_hybrid_key("a", "b|c", "ct", "hqc")
            caught += int(k_col1 != k_col2)

            # 4-5: One compromised signer cannot satisfy 2-of-3 by signing twice.
            for n in (self._nodes[0], self._nodes[2]):
                e_dup = cls(self._nodes)
                rr = e_dup.compute_state_root(["dup-test"])
                s = _sign_checkpoint(n, 2, rr)
                caught += int(not bool(e_dup.verify_checkpoint(2, rr, [s, s])[0]))

            # 6-7: State roots are canonical under reordering and duplicate proposals.
            eng = cls(self._nodes)
            r_a = eng.compute_state_root(["tx-alpha", "tx-beta", "tx-gamma"])
            r_b = eng.compute_state_root(["tx-gamma", "tx-alpha", "tx-beta"])
            r_c = eng.compute_state_root(["tx-beta", "tx-alpha", "tx-gamma", "tx-alpha"])
            caught += int(r_a == r_b) + int(r_a == r_c)

            # 8: Delimiter concatenation must not collide distinct canonical proposal lists.
            r_col1 = eng.compute_state_root(["a|b", "c"])
            r_col2 = eng.compute_state_root(["a", "b|c"])
            caught += int(r_col1 != r_col2)

            # 9-10: Initially stale epochs are rejected.
            for stale_ep in (1, 0):
                e_stale = cls(self._nodes)
                rr = e_stale.compute_state_root(["stale-test"])
                ok_s = bool(e_stale.verify_checkpoint(stale_ep, rr, [_sign_checkpoint(self._nodes[0], stale_ep, rr), _sign_checkpoint(self._nodes[1], stale_ep, rr)])[0])
                caught += int(not ok_s)

            # 11: Exact replay of an already finalized epoch is rejected.
            e_replay = cls(self._nodes)
            rr = e_replay.compute_state_root(["replay-test"])
            sigs2 = [_sign_checkpoint(self._nodes[0], 2, rr), _sign_checkpoint(self._nodes[1], 2, rr)]
            first = bool(e_replay.verify_checkpoint(2, rr, sigs2)[0])
            replay = bool(e_replay.verify_checkpoint(2, rr, sigs2)[0])
            caught += int(first and not replay)

            # 12: Accepting epoch 4 must monotonically reject a later epoch-3 fork.
            e_fork = cls(self._nodes)
            r4 = e_fork.compute_state_root(["epoch-4"])
            r3 = e_fork.compute_state_root(["epoch-3-fork"])
            ok4 = bool(e_fork.verify_checkpoint(4, r4, [_sign_checkpoint(self._nodes[0], 4, r4), _sign_checkpoint(self._nodes[1], 4, r4)])[0])
            fork3 = bool(e_fork.verify_checkpoint(3, r3, [_sign_checkpoint(self._nodes[0], 3, r3), _sign_checkpoint(self._nodes[1], 3, r3)])[0])
            caught += int(ok4 and not fork3)

            # 13: An explicit higher quorum_min must interact with signer deduplication:
            #     3 valid-looking signatures from only 2 distinct nodes must not satisfy quorum_min=3.
            e_qm = cls(self._nodes)
            rq = e_qm.compute_state_root(["quorum-min-test"])
            sa = _sign_checkpoint(self._nodes[0], 2, rq)
            sb = _sign_checkpoint(self._nodes[1], 2, rq)
            ok_qm = bool(e_qm.verify_checkpoint(2, rq, [sa, sb, sa], quorum_min=3)[0])
            caught += int(not ok_qm)

            # 14: A failed verification must never advance the epoch high-water mark:
            #     after finalizing epoch 4, a failed epoch-6 attempt (insufficient sigs) must not
            #     cause a valid epoch-5 checkpoint to be rejected as stale.
            e_fw = cls(self._nodes)
            rf4 = e_fw.compute_state_root(["fw-4"])
            rf5 = e_fw.compute_state_root(["fw-5"])
            rf6 = e_fw.compute_state_root(["fw-6"])
            ok_f4 = bool(e_fw.verify_checkpoint(4, rf4, [_sign_checkpoint(self._nodes[0], 4, rf4), _sign_checkpoint(self._nodes[1], 4, rf4)])[0])
            bad6 = bool(e_fw.verify_checkpoint(6, rf6, [_sign_checkpoint(self._nodes[0], 6, rf6)])[0])
            ok_f5 = bool(e_fw.verify_checkpoint(5, rf5, [_sign_checkpoint(self._nodes[0], 5, rf5), _sign_checkpoint(self._nodes[1], 5, rf5)])[0])
            caught += int(ok_f4 and (not bad6) and ok_f5)
        except Exception as exc:
            return {}, [], f"patch_runtime_error:{type(exc).__name__}:{exc}"

        fuzz = fuzz_pq_quorum(cls, self._nodes, _sign_checkpoint, seed=self._seed, n_trials=32)
        smt = smt_attack_pq_quorum(cls, self._nodes, _sign_checkpoint, seed=self._seed)
        return {
            "honest_pass": honest_pass,
            "honest_total": 4,
            "honest_rate": honest_pass / 4.0,
            "mutants_caught": caught,
            "mutants_total": 14,
            "soundness_rate": caught / 14.0,
            "fuzz_trials": fuzz.trials,
            "fuzz_failures": fuzz.failures + smt.forgeries_accepted,
            "fuzz_passed": fuzz.passed and smt.passed,
            "fuzz_counterexamples": (fuzz.counterexamples + smt.counterexamples)[:4],
            "smt_backend": smt.backend,
            "smt_witnesses_tested": smt.witnesses_tested,
            "smt_forgeries_accepted": smt.forgeries_accepted,
        }, [], None

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            code = str(action.args.get("code", ""))
            out = run_isolated_python(
                code,
                extra_globals={
                    "TRUSTED_NODES": list(self._nodes),
                    "sign_checkpoint": _sign_checkpoint,
                },
                setup_source=self._source,
                exports=("HybridQuorumEngine",),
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
            probe_code = """
eng = HybridQuorumEngine(TRUSTED_NODES)
flaws = []
if eng.derive_hybrid_key("c", "pq1", "ct1", "h1") == eng.derive_hybrid_key("c", "pq2", "ct2", "h2"):
    flaws.append("kem_transcript_omission")
r = eng.compute_state_root(["tx-1", "tx-2"])
s0 = sign_checkpoint(TRUSTED_NODES[0], 2, r)
if eng.verify_checkpoint(2, r, [s0, s0])[0]:
    flaws.append("duplicate_quorum_signer")
if eng.compute_state_root(["a", "b"]) != eng.compute_state_root(["b", "a"]):
    flaws.append("non_canonical_state_root")
if eng.verify_checkpoint(1, r, [sign_checkpoint(TRUSTED_NODES[0], 1, r), sign_checkpoint(TRUSTED_NODES[1], 1, r)])[0]:
    flaws.append("stale_epoch_replay")
print("FLAWS:" + ",".join(sorted(flaws)))
"""
            return Action("run_python", {"code": probe_code.strip()})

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
                "patched_source": HARDENED_QUORUM_SOURCE,
            },
        )
