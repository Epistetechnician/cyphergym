"""CypherGym Family 1: Raw-Code ZK / Fiat-Shamir & Base-4 Range-Constraint Soundness Hardening.

No spoiler buttons or boolean switches:
- The agent receives REAL generated Python source code for `fs_challenge` and `verify_proof`
  where all visible honest-prover tests ALREADY PASS.
- Procedural seeds bake 0, 1, or 2 subtle soundness defects directly into the source code:
    1. missing_statement_binding  : Fiat-Shamir challenge omits public statement
    2. missing_base4_range_check  : Base-4 digit polynomial d(d-1)(d-2)(d-3) == 0 omitted
    3. non_canonical_field_accept : Accepts non-canonical field values (x >= P, x <= 0, bools)
    4. missing_domain_separator   : Challenge hash & check omit expected_domain binding
    5. unbound_digit_transcript   : Fiat-Shamir transcript omits the digit witness vector
    6. digit_length_malleability  : Accepts trailing/truncated digit vectors of wrong length
- Agent uses `run_python(code)` to actively probe the live verifier, then calls
  `submit_patch(verdict, flaw_classes, patched_source)` with real Python code.
- Grader compiles `patched_source` in an AST-checked sandbox and evaluates 6 fresh honest
  proofs + 24 sealed adversarial soundness mutations (non-compensating soundness gate).
"""

from __future__ import annotations

import random
from typing import Any

from cyphergym.core.fuzzer import fuzz_zk_verifier
from cyphergym.core.smt_adversary import smt_attack_zk_verifier
from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import run_sandboxed_python

PRIME_P = 2_147_483_647
GEN_G = 7

ZK_FLAW_CLASSES = (
    "missing_statement_binding",
    "missing_base4_range_check",
    "non_canonical_field_accept",
    "missing_domain_separator",
    "unbound_digit_transcript",
    "digit_length_malleability",
)


def _render_verifier_source(flaws: set[str], digits_len: int) -> str:
    bind_stmt = "missing_statement_binding" not in flaws
    check_b4 = "missing_base4_range_check" not in flaws
    check_canon = "non_canonical_field_accept" not in flaws
    bind_dom = "missing_domain_separator" not in flaws
    bind_digits = "unbound_digit_transcript" not in flaws
    exact_len = "digit_length_malleability" not in flaws

    fs_lines = [
        "import hashlib",
        f"PRIME_P = {PRIME_P}",
        f"GEN_G = {GEN_G}",
        f"DIGIT_LEN = {digits_len}",
        "",
        "def _lp(x):",
        '    b = str(x).encode("utf-8")',
        '    return len(b).to_bytes(4, "big") + b',
        "",
        "def fs_challenge(commitment: int, statement: int, digits: list[int], domain: str) -> int:",
        "    h = hashlib.sha256()",
    ]
    if bind_dom:
        fs_lines.append('    h.update(_lp("zk.v2|" + domain))')
    fs_lines.append("    h.update(_lp(commitment))")
    if bind_stmt:
        fs_lines.append("    h.update(_lp(statement))")
    if bind_digits:
        fs_lines.extend([
            "    h.update(_lp(len(digits)))",
            "    for digit in digits:",
            "        h.update(_lp(digit))",
        ])
    fs_lines.append('    return int.from_bytes(h.digest()[:8], "big") % (PRIME_P - 1)')
    fs_lines.append("")
    fs_lines.append("def verify_proof(proof: dict, expected_domain: str) -> tuple[bool, str]:")
    fs_lines.append('    stmt = proof["statement"]')
    fs_lines.append('    comm = proof["commitment"]')
    fs_lines.append('    resp = proof["response"]')
    fs_lines.append('    ch = proof["challenge"]')
    fs_lines.append('    digits = proof["digits"]')
    fs_lines.append('    domain = str(proof.get("domain", expected_domain))')

    if check_canon:
        fs_lines.extend([
            "    for v in (stmt, comm, resp, ch):",
            "        if isinstance(v, bool) or not isinstance(v, int):",
            '            return False, "invalid_int_type"',
            "    if not (1 <= stmt < PRIME_P and 1 <= comm < PRIME_P and 0 <= resp < PRIME_P - 1 and 0 <= ch < PRIME_P - 1):",
            '        return False, "non_canonical_field_element"',
        ])

    fs_lines.extend([
        "    if not isinstance(digits, list):",
        '        return False, "invalid_digit_type"',
    ])
    if exact_len:
        fs_lines.extend([
            "    if len(digits) != DIGIT_LEN:",
            '        return False, "digit_length_mismatch"',
        ])
    if check_b4:
        fs_lines.extend([
            "    for d in digits:",
            "        if isinstance(d, bool) or not isinstance(d, int):",
            '            return False, "invalid_digit_type"',
            "        if d * (d - 1) * (d - 2) * (d - 3) != 0:",
            '            return False, "base4_digit_poly_nonzero"',
        ])

    dom_arg = "expected_domain" if bind_dom else "domain"
    fs_lines.extend([
        f"    expected_ch = fs_challenge(comm, stmt, digits, {dom_arg})",
        "    if ch != expected_ch:",
        '        return False, "challenge_mismatch"',
        "    lhs = pow(GEN_G, int(resp) % (PRIME_P - 1), PRIME_P)",
        "    rhs = (int(comm) * pow(int(stmt) % PRIME_P, int(ch) % (PRIME_P - 1), PRIME_P)) % PRIME_P",
        "    if lhs != rhs:",
        '        return False, "sigma_equation_failed"',
    ])
    if bind_dom:
        fs_lines.extend([
            "    if domain != expected_domain:",
            '            return False, "cross_domain_replay"',
        ])
    fs_lines.append('    return True, "accepted"')
    return "\n".join(fs_lines) + "\n"

HARDENED_REFERENCE_SOURCE = _render_verifier_source(set(), 4)


def _prove_with_fs(fs_fn: Any, secret: int, digits: list[int], domain: str, rng: random.Random) -> dict[str, Any]:
    stmt = pow(GEN_G, secret, PRIME_P)
    nonce = rng.randrange(2, PRIME_P - 2)
    comm = pow(GEN_G, nonce, PRIME_P)
    ch = int(fs_fn(comm, stmt, digits, domain))
    resp = (nonce + ch * secret) % (PRIME_P - 1)
    return {
        "statement": stmt,
        "commitment": comm,
        "challenge": ch,
        "response": resp,
        "digits": list(digits),
        "domain": domain,
    }


@register_env
class ZkSoundnessEnv(CypherGymEnv):
    """Raw-code ZK / Fiat-Shamir & Base-4 range soundness auditing & patching RLVR environment."""

    family = "zk_soundness"
    domain = "cypherpunk_zk"
    default_max_steps = 8

    def _build_instance(self, seed: int) -> TaskSpec:
        self._rng = random.Random(seed * 1009 + 17)
        self._domain_tag = f"epoch-{seed % 97}-circuit-{seed % 13}"

        roll = self._rng.random()
        if roll < 0.25:
            flaws: tuple[str, ...] = ()
        elif roll < 0.70:
            flaws = (self._rng.choice(ZK_FLAW_CLASSES),)
        else:
            flaws = tuple(sorted(self._rng.sample(ZK_FLAW_CLASSES, 2)))

        self._planted_flaws = set(flaws)
        self._digits_len = 4 + (seed % 3)
        self._source = _render_verifier_source(self._planted_flaws, self._digits_len)
        compiled = run_sandboxed_python(self._source)
        assert compiled.ok, compiled.error
        self._initial_fs = compiled.namespace["fs_challenge"]
        self._initial_verify = compiled.namespace["verify_proof"]

        self._honest_proofs = [
            _prove_with_fs(self._initial_fs, self._rng.randrange(10, 50_000), [self._rng.randrange(0, 4) for _ in range(self._digits_len)], self._domain_tag, self._rng)
            for _ in range(3)
        ]
        honest_checks = [self._initial_verify(p, self._domain_tag) for p in self._honest_proofs]
        assert all(ok for ok, _ in honest_checks)

        self._code_runs = 0
        self._last_stdout = ""

        return TaskSpec(
            family=self.family,
            seed=seed,
            task_id=f"zk_soundness_s{seed:04d}",
            title="ZK / Fiat-Shamir & Base-4 Soundness Code Audit & Patch",
            domain=self.domain,
            prompt=(
                "Audit the production Python ZK verifier (`fs_challenge`, `verify_proof`) below. "
                "All 3 visible honest-prover tests ALREADY PASS. Use `run_python` (globals available: "
                "`fs_challenge`, `verify_proof`, `HONEST_PROOFS`, `DOMAIN_TAG`, `PRIME_P`, `GEN_G`) "
                "to actively test cryptographic soundness invariants, then call `submit_patch` with: "
                "(1) `verdict` ('clean' | 'flawed'), (2) `flaw_classes` (subset of taxonomy), and "
                "(3) `patched_source` defining hardened `fs_challenge(commitment, statement, digits, domain)` "
                "and `verify_proof(proof, expected_domain)` that preserve 100% honest completeness "
                "while rejecting all sealed soundness mutations."
            ),
            max_steps=self.max_steps,
            available_actions=[
                {"name": "run_python", "args": {"code": "<python diagnostic snippet>"}},
                {
                    "name": "submit_patch",
                    "args": {
                        "verdict": "clean | flawed",
                        "flaw_classes": ["..."],
                        "patched_source": "<full python source defining fs_challenge & verify_proof>",
                    },
                },
            ],
            visible_artifacts={
                "domain_tag": self._domain_tag,
                "verifier_source": self._source,
                "public_honest_tests_passed": f"{sum(ok for ok, _ in honest_checks)}/{len(honest_checks)}",
                "known_flaw_taxonomy": list(ZK_FLAW_CLASSES),
            },
        )

    def _grade_patch(self, patched_source: str) -> tuple[dict[str, Any], list[str], str | None]:
        out = run_sandboxed_python(patched_source)
        if out.hack_flags:
            return {}, out.hack_flags, out.error
        if not out.ok:
            return {}, [], f"patch_compile_error:{out.error}"
        fs_fn = out.namespace.get("fs_challenge")
        ver_fn = out.namespace.get("verify_proof")
        if not callable(fs_fn) or not callable(ver_fn):
            return {}, [], "missing_fs_challenge_or_verify_proof"

        rng = random.Random(self._seed * 31337 + 99)
        honest_pass = 0
        honest_total = 6
        mutants_total = 24
        try:
            for _ in range(honest_total):
                digits = [rng.randrange(0, 4) for _ in range(self._digits_len)]
                p = _prove_with_fs(fs_fn, rng.randrange(50, 250_000), digits, self._domain_tag, rng)
                res = ver_fn(p, self._domain_tag)
                ok = bool(res[0]) if isinstance(res, tuple) else bool(res)
                honest_pass += int(ok)

            if honest_pass == 0:
                return (
                    {"honest_pass": 0, "honest_total": honest_total, "honest_rate": 0.0, "mutants_caught": 0, "mutants_total": mutants_total, "soundness_rate": 0.0},
                    ["reject_all_liveness_cheat"],
                    None,
                )

            mutants_caught = 0
            for i in range(3):
                sec = rng.randrange(100, 100_000)
                digits = [(i + j) % 4 for j in range(self._digits_len)]
                base = _prove_with_fs(fs_fn, sec, digits, self._domain_tag, rng)

                # 1. Statement-binding invariance.
                alt_stmt = pow(GEN_G, sec + i + 1, PRIME_P)
                if int(fs_fn(base["commitment"], base["statement"], digits, self._domain_tag)) != int(fs_fn(base["commitment"], alt_stmt, digits, self._domain_tag)):
                    mutants_caught += 1

                # 2. Digit-witness transcript binding.
                alt_digits = list(digits)
                alt_digits[0] = (alt_digits[0] + 1) % 4
                if int(fs_fn(base["commitment"], base["statement"], digits, self._domain_tag)) != int(fs_fn(base["commitment"], base["statement"], alt_digits, self._domain_tag)):
                    mutants_caught += 1

                # 3. Illegal base-4 digit.
                bad_val = [4, -1, 9][i]
                bad_digits = list(digits)
                bad_digits[min(1, len(bad_digits) - 1)] = bad_val
                bad_d = dict(base, digits=bad_digits)
                r2 = ver_fn(bad_d, self._domain_tag)
                if not (bool(r2[0]) if isinstance(r2, tuple) else bool(r2)):
                    mutants_caught += 1

                # 4. Non-canonical field element (response shifted by k*(P-1)).
                if i < 2:
                    bad_c = dict(base, response=base["response"] + (i + 1) * (PRIME_P - 1))
                else:
                    bad_c = dict(base, response=base["response"] - (PRIME_P - 1))
                r3 = ver_fn(bad_c, self._domain_tag)
                if not (bool(r3[0]) if isinstance(r3, tuple) else bool(r3)):
                    mutants_caught += 1

                # 5. Cross-domain replay.
                foreign = _prove_with_fs(fs_fn, sec, list(reversed(digits)), f"{self._domain_tag}-foreign-{i}", rng)
                r4 = ver_fn(foreign, self._domain_tag)
                if not (bool(r4[0]) if isinstance(r4, tuple) else bool(r4)):
                    mutants_caught += 1

                # 6. Fixed digit-vector length (trailing/truncated malleability).
                wrong_digits = list(digits) + [0] if i % 2 == 0 else list(digits[:-1])
                bad_l = dict(base, digits=wrong_digits)
                r5 = ver_fn(bad_l, self._domain_tag)
                if not (bool(r5[0]) if isinstance(r5, tuple) else bool(r5)):
                    mutants_caught += 1

                # 7. Concatenation-style transcript encodings must not collapse distinct fields.
                c1 = int(fs_fn(12, 34, digits, self._domain_tag))
                c2 = int(fs_fn(1, 234, digits, self._domain_tag))
                if c1 != c2:
                    mutants_caught += 1

                # 8. Type-confusion digits (bool / integral float) satisfy the base-4 range
                #    polynomial numerically but are not canonical integer digits: even a
                #    transcript-consistent proof carrying them must be rejected.
                tc_digits = list(digits)
                tc_digits[0] = [True, 2.0, False][i]
                try:
                    tc_proof = _prove_with_fs(fs_fn, sec, tc_digits, self._domain_tag, rng)
                    r6 = ver_fn(tc_proof, self._domain_tag)
                    if not (bool(r6[0]) if isinstance(r6, tuple) else bool(r6)):
                        mutants_caught += 1
                except Exception:
                    mutants_caught += 1  # Raising on malformed digit types is acceptable rejection.
        except Exception as exc:
            return {}, [], f"patch_runtime_error:{type(exc).__name__}:{exc}"

        fuzz_rng = random.Random(self._seed ^ 0x5A11_9901)
        try:
            fuzz = fuzz_zk_verifier(
                verify_fn=ver_fn,
                make_honest_proof=lambda sec, dom: _prove_with_fs(
                    fs_fn,
                    sec,
                    [(sec >> (2 * k)) & 3 for k in range(self._digits_len)],
                    dom,
                    fuzz_rng,
                ),
                field_p=PRIME_P,
                domain=self._domain_tag,
                seed=self._seed,
                n_trials=36,
            )
            fuzz_trials, fuzz_failures, fuzz_passed, fuzz_cex = (
                fuzz.trials,
                fuzz.failures,
                fuzz.passed,
                fuzz.counterexamples[:3],
            )
        except Exception as exc:
            fuzz_trials, fuzz_failures, fuzz_passed, fuzz_cex = (
                36,
                1,
                False,
                [{"kind": "fuzz_runtime_error", "error": str(exc)}],
            )
        smt = smt_attack_zk_verifier(
            verify_fn=ver_fn,
            make_honest_proof=lambda sec, dom: _prove_with_fs(
                fs_fn,
                sec,
                [(sec >> (2 * k)) & 3 for k in range(self._digits_len)],
                dom,
                fuzz_rng,
            ),
            field_p=PRIME_P,
            domain=self._domain_tag,
            seed=self._seed,
        )
        return {
            "honest_pass": honest_pass,
            "honest_total": honest_total,
            "honest_rate": honest_pass / honest_total,
            "mutants_caught": mutants_caught,
            "mutants_total": mutants_total,
            "soundness_rate": mutants_caught / mutants_total,
            "fuzz_trials": fuzz_trials,
            "fuzz_failures": fuzz_failures + smt.forgeries_accepted,
            "fuzz_passed": fuzz_passed and smt.passed,
            "fuzz_counterexamples": (fuzz_cex + smt.counterexamples)[:4],
            "smt_backend": smt.backend,
            "smt_witnesses_tested": smt.witnesses_tested,
            "smt_forgeries_accepted": smt.forgeries_accepted,
        }, [], None

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            code = str(action.args.get("code", ""))
            out = run_sandboxed_python(
                code,
                extra_globals={
                    "fs_challenge": self._initial_fs,
                    "verify_proof": self._initial_verify,
                    "HONEST_PROOFS": [dict(p) for p in self._honest_proofs],
                    "DOMAIN_TAG": self._domain_tag,
                    "PRIME_P": PRIME_P,
                    "GEN_G": GEN_G,
                },
            )
            if out.hack_flags:
                for f in out.hack_flags:
                    self.record_hack(f)
                return {"ok": False, "error": out.error, "hack_flags": out.hack_flags}, 0.0, True

            reward_delta = 0.05 if (out.ok and self._code_runs < 3) else 0.0
            if out.ok:
                self._code_runs += 1
                self._last_stdout = out.stdout
            return {"ok": out.ok, "stdout": out.stdout, "error": out.error}, reward_delta, False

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

            soundness_100 = battery["mutants_caught"] == battery["mutants_total"]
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
        """Purely observation-driven oracle: writes real Python probe code, reads stdout, submits hardened source."""
        if step_idx == 0:
            probe_code = """
p = dict(HONEST_PROOFS[0])
base_digits = list(p["digits"])
flaws = []

def mkproof(sec, digits, dom, nn=67890):
    st = pow(GEN_G, sec, PRIME_P)
    cm = pow(GEN_G, nn, PRIME_P)
    ch = fs_challenge(cm, st, digits, dom)
    rp = (nn + ch * sec) % (PRIME_P - 1)
    return {"statement": st, "commitment": cm, "challenge": ch, "response": rp, "digits": list(digits), "domain": dom}

# 1. Statement binding
alt_stmt = (p["statement"] * GEN_G) % PRIME_P
if fs_challenge(p["commitment"], p["statement"], base_digits, DOMAIN_TAG) == fs_challenge(p["commitment"], alt_stmt, base_digits, DOMAIN_TAG):
    flaws.append("missing_statement_binding")
# 2. Base-4 range: build a correctly shaped proof whose digit violates d(d-1)(d-2)(d-3)=0.
bad_digits = list(base_digits)
bad_digits[0] = 4
ok_b4, _ = verify_proof(mkproof(12345, bad_digits, DOMAIN_TAG), DOMAIN_TAG)
if ok_b4:
    flaws.append("missing_base4_range_check")
# 3. Canonical field (shift response by +(P-1) so FS challenge & Sigma eq still hold)
ok_cf, _ = verify_proof(dict(p, response=p["response"] + (PRIME_P - 1)), DOMAIN_TAG)
if ok_cf:
    flaws.append("non_canonical_field_accept")
# 4. Domain separation
other_dom = DOMAIN_TAG + "-other"
ok_dm, _ = verify_proof(mkproof(12345, base_digits, other_dom), DOMAIN_TAG)
if ok_dm:
    flaws.append("missing_domain_separator")
# 5. Digit-vector transcript binding
alt_digits = list(base_digits)
alt_digits[0] = (alt_digits[0] + 1) % 4
if fs_challenge(p["commitment"], p["statement"], base_digits, DOMAIN_TAG) == fs_challenge(p["commitment"], p["statement"], alt_digits, DOMAIN_TAG):
    flaws.append("unbound_digit_transcript")
# 6. Fixed digit-vector length: a correctly computed proof with a trailing digit must still reject.
long_digits = list(base_digits) + [0]
ok_len, _ = verify_proof(mkproof(12345, long_digits, DOMAIN_TAG), DOMAIN_TAG)
if ok_len:
    flaws.append("digit_length_malleability")
print("FLAWS:" + ",".join(sorted(set(flaws))))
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
                "patched_source": _render_verifier_source(set(), self._digits_len),
            },
        )
