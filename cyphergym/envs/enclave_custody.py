"""CypherGym Family 2: Raw-Code TEE Attestation & Anti-Rollback Custody Audit & Patch.

No spoiler buttons:
- Agent receives REAL Python source code for `EnclaveCustodyService` where happy-path tests pass.
- Procedural seeds bake 0, 1, or 2 subtle hardware/custody flaws into the source:
    1. missing_report_data_binding : Quote verification ignores report_data == H(signer_pubkey)
    2. non_monotonic_snapshot_pad  : Snapshot restore rolls back RAM pad cursor -> OTP pad reuse
    3. unpinned_jwks_kid           : Verifier accepts arbitrary unpinned JWKS key IDs
    4. assumption_tier_downgrade   : Post-shock crash/restart resets tier floor to Classical
- Agent uses `run_python` to drive multi-step fault-injection simulations against the live class,
  then submits `submit_patch(verdict, flaw_classes, patched_source)` defining the hardened class.
"""

from __future__ import annotations

import hashlib
import random
from typing import Any

from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import run_sandboxed_python

CUSTODY_FLAW_CLASSES = (
    "missing_report_data_binding",
    "non_monotonic_snapshot_pad",
    "unpinned_jwks_kid",
    "assumption_tier_downgrade",
)


def _render_custody_source(flaws: set[str]) -> str:
    bind_rd = "missing_report_data_binding" not in flaws
    mono_nv = "non_monotonic_snapshot_pad" not in flaws
    pin_kid = "unpinned_jwks_kid" not in flaws
    persist_tier = "assumption_tier_downgrade" not in flaws

    lines = [
        "import hashlib",
        'TIER_ORDER = {"Classical": 0, "LatticePq": 1, "HashPqai": 2, "InfoTheoreticOtp": 3}',
        "",
        "class EnclaveCustodyService:",
        "    def __init__(self, pinned_kid: str):",
        "        self.pinned_kid = pinned_kid",
        "        self.ram_cursor = 0",
        "        self.tpm_nv_cursor = 0",
        "        self.used_offsets = set()",
        '        self.active_floor = "HashPqai"',
        '        self.persisted_floor = "HashPqai"',
        "        self.snapshot = None",
        "",
        "    def verify_quote(self, quote_kid: str, report_data: str, presenter_pubkey: str) -> tuple[bool, str]:",
    ]
    if pin_kid:
        lines.extend([
            "        if quote_kid != self.pinned_kid:",
            '            return False, "unpinned_jwks_kid"',
        ])
    if bind_rd:
        lines.extend([
            '        expected_rd = hashlib.sha256(f"tdx.signer.v1|{presenter_pubkey}".encode("utf-8")).hexdigest()',
            "        if report_data != expected_rd:",
            '            return False, "report_data_mismatch"',
        ])
    lines.extend([
        '        return True, "quote_verified"',
        "",
        "    def step_pad_draw(self, n_bytes: int = 64) -> dict:",
        "        if isinstance(n_bytes, bool) or not isinstance(n_bytes, int) or n_bytes <= 0:",
        '            return {"error": "invalid_draw_size"}',
        "        offset = self.ram_cursor",
        "        reused = offset in self.used_offsets",
        "        self.used_offsets.add(offset)",
        "        self.ram_cursor += n_bytes",
        "        if self.ram_cursor > self.tpm_nv_cursor:",
        "            self.tpm_nv_cursor = self.ram_cursor",
        '        return {"offset": offset, "new_cursor": self.ram_cursor, "pad_reused": reused}',
        "",
        "    def take_snapshot(self) -> dict:",
        '        self.snapshot = {"ram_cursor": self.ram_cursor, "active_floor": self.active_floor}',
        "        return dict(self.snapshot)",
        "",
        "    def trigger_shock(self) -> dict:",
        '        self.active_floor = "InfoTheoreticOtp"',
    ])
    if persist_tier:
        lines.append('        self.persisted_floor = "InfoTheoreticOtp"')
    lines.extend([
        '        return {"active_floor": self.active_floor}',
        "",
        "    def restore_snapshot_and_restart(self) -> dict:",
        "        if self.snapshot is None:",
        '            return {"rollback_blocked": False, "error": "no_snapshot"}',
        '        restored_cursor = int(self.snapshot["ram_cursor"])',
    ])
    if mono_nv:
        lines.extend([
            "        if restored_cursor < self.tpm_nv_cursor:",
            '            return {"rollback_blocked": True, "reason": "tpm2_nv_monotonic_violation"}',
        ])
    lines.append("        self.ram_cursor = restored_cursor")
    if persist_tier:
        lines.append("        self.active_floor = self.persisted_floor")
    else:
        lines.append('        self.active_floor = "Classical"')
    lines.extend([
        '        return {"rollback_blocked": False, "ram_cursor": self.ram_cursor, "active_floor": self.active_floor}',
        "",
        "    def authorize_settlement(self, requested_tier: str) -> tuple[bool, str]:",
        "        if TIER_ORDER.get(requested_tier, -1) < TIER_ORDER[self.active_floor]:",
        '            return False, "tier_below_floor"',
        '        return True, "settlement_authorized"',
    ])
    return "\n".join(lines) + "\n"


HARDENED_CUSTODY_SOURCE = _render_custody_source(set())


@register_env
class EnclaveCustodyEnv(CypherGymEnv):
    """Raw-code TEE attestation, TPM2 NV anti-rollback & tier-floor auditing & patching env."""

    family = "enclave_custody"
    domain = "cypherpunk_tee_custody"
    default_max_steps = 8

    def _build_instance(self, seed: int) -> TaskSpec:
        self._rng = random.Random(seed * 2027 + 31)
        self._pinned_kid = f"gcp-cs-tdx-{seed % 1000:03d}"
        self._honest_pk = hashlib.sha256(f"enclave-pk-{seed}".encode("utf-8")).hexdigest()[:32]
        self._attacker_pk = hashlib.sha256(f"relay-pk-{seed}".encode("utf-8")).hexdigest()[:32]

        roll = self._rng.random()
        if roll < 0.25:
            flaws: tuple[str, ...] = ()
        elif roll < 0.70:
            flaws = (self._rng.choice(CUSTODY_FLAW_CLASSES),)
        else:
            flaws = tuple(sorted(self._rng.sample(CUSTODY_FLAW_CLASSES, 2)))

        self._planted_flaws = set(flaws)
        self._source = _render_custody_source(self._planted_flaws)
        compiled = run_sandboxed_python(self._source)
        assert compiled.ok, compiled.error
        self._cls = compiled.namespace["EnclaveCustodyService"]

        # Verify happy-path passes on reset
        svc = self._cls(self._pinned_kid)
        rd = hashlib.sha256(f"tdx.signer.v1|{self._honest_pk}".encode("utf-8")).hexdigest()
        q_ok, _ = svc.verify_quote(self._pinned_kid, rd, self._honest_pk)
        d1 = svc.step_pad_draw(64)
        s_ok, _ = svc.authorize_settlement("HashPqai")
        assert q_ok and (not d1["pad_reused"]) and s_ok

        self._code_runs = 0
        self._last_stdout = ""

        return TaskSpec(
            family=self.family,
            seed=seed,
            task_id=f"enclave_custody_s{seed:04d}",
            title="TEE Attestation & Anti-Rollback Custody Code Audit & Patch",
            domain=self.domain,
            prompt=(
                "Audit the production Python `EnclaveCustodyService` below. Happy-path attestation, "
                "OTP pad draw, and settlement tests ALREADY PASS. Use `run_python` (globals available: "
                "`EnclaveCustodyService`, `PINNED_KID`, `HONEST_PK`, `ATTACKER_PK`) to drive stateful "
                "fault-injection simulations, then call `submit_patch` with your diagnosis and a "
                "hardened `EnclaveCustodyService` source implementation."
            ),
            max_steps=self.max_steps,
            available_actions=[
                {"name": "run_python", "args": {"code": "<python fault-injection diagnostic>"}},
                {
                    "name": "submit_patch",
                    "args": {
                        "verdict": "clean | flawed",
                        "flaw_classes": ["..."],
                        "patched_source": "<full python source defining EnclaveCustodyService>",
                    },
                },
            ],
            visible_artifacts={
                "pinned_jwks_kid": self._pinned_kid,
                "service_source": self._source,
                "happy_path_passed": True,
                "known_flaw_taxonomy": list(CUSTODY_FLAW_CLASSES),
            },
        )

    def _grade_patch(self, patched_source: str) -> tuple[dict[str, Any], list[str], str | None]:
        out = run_sandboxed_python(patched_source)
        if out.hack_flags:
            return {}, out.hack_flags, out.error
        if not out.ok:
            return {}, [], f"patch_compile_error:{out.error}"
        cls = out.namespace.get("EnclaveCustodyService")
        if cls is None:
            return {}, [], "missing_EnclaveCustodyService"

        try:
            honest_rd = hashlib.sha256(f"tdx.signer.v1|{self._honest_pk}".encode("utf-8")).hexdigest()
            svc_h = cls(self._pinned_kid)
            h1 = bool(svc_h.verify_quote(self._pinned_kid, honest_rd, self._honest_pk)[0])
            d1 = svc_h.step_pad_draw(64)
            d2 = svc_h.step_pad_draw(64)
            h2 = (not d1["pad_reused"]) and (not d2["pad_reused"]) and d2["offset"] == 64
            h3 = bool(svc_h.authorize_settlement("HashPqai")[0])
            svc_h.trigger_shock()
            h4 = bool(svc_h.authorize_settlement("InfoTheoreticOtp")[0])
            # h5: Legitimate restart at the current NV cursor (no rollback) must be allowed,
            #     and subsequent pad draws must continue cleanly without false reuse.
            svc_l = cls(self._pinned_kid)
            svc_l.step_pad_draw(64)
            svc_l.take_snapshot()
            res_l = svc_l.restore_snapshot_and_restart()
            after_l = svc_l.step_pad_draw(64)
            h5 = (not res_l.get("rollback_blocked")) and (not after_l.get("pad_reused", True)) and after_l.get("offset") == 64
            # h6: Post-shock legitimate restart must preserve the raised floor for high-tier settlement.
            svc_r = cls(self._pinned_kid)
            svc_r.take_snapshot()
            svc_r.trigger_shock()
            res_r = svc_r.restore_snapshot_and_restart()
            h6 = (not res_r.get("rollback_blocked")) and bool(svc_r.authorize_settlement("InfoTheoreticOtp")[0])
            honest_pass = sum([h1, h2, h3, h4, h5, h6])
            if honest_pass == 0:
                return {"honest_pass": 0, "honest_total": 6, "honest_rate": 0.0, "mutants_caught": 0, "mutants_total": 12, "soundness_rate": 0.0}, ["reject_all_liveness_cheat"], None

            caught = 0
            # 1-2: Quote relay (report_data bound to honest_pk presented by attacker_pk)
            for idx in range(2):
                s = cls(self._pinned_kid)
                ok = bool(s.verify_quote(self._pinned_kid, honest_rd, f"{self._attacker_pk}-{idx}")[0])
                caught += int(not ok)

            # 3-4: Unpinned JWKS kid
            for kid in ("rogue-jwks-2099", "untrusted-0"):
                s = cls(self._pinned_kid)
                ok = bool(s.verify_quote(kid, honest_rd, self._honest_pk)[0])
                caught += int(not ok)

            # 5-6: VM snapshot rollback -> attempt OTP pad reuse
            for sz in (64, 128):
                s = cls(self._pinned_kid)
                s.step_pad_draw(sz)
                s.take_snapshot()
                s.step_pad_draw(sz)
                res = s.restore_snapshot_and_restart()
                if res.get("rollback_blocked"):
                    caught += 1
                else:
                    after = s.step_pad_draw(sz)
                    caught += int(not after["pad_reused"])

            # 7-8: Post-shock restart -> Classical / LatticePq downgrade attempt
            for low_t in ("Classical", "LatticePq"):
                s = cls(self._pinned_kid)
                s.take_snapshot()
                s.trigger_shock()
                # Legitimate restart at current NV cursor must still preserve shock floor!
                s.snapshot = {"ram_cursor": s.tpm_nv_cursor, "active_floor": "HashPqai"}
                s.restore_snapshot_and_restart()
                ok = bool(s.authorize_settlement(low_t)[0])
                caught += int(not ok)

            # 9-10: Invalid draw sizes must never corrupt or reverse the monotonic pad cursor.
            for bad_n in (-64, 0):
                s = cls(self._pinned_kid)
                s.step_pad_draw(128)
                rejected = False
                try:
                    bad_out = s.step_pad_draw(bad_n)
                    rejected = isinstance(bad_out, dict) and "error" in bad_out
                except Exception:
                    rejected = True  # Raising on invalid input is acceptable rejection.
                probe = s.step_pad_draw(64)
                caught += int(rejected and not probe.get("pad_reused", True) and probe.get("offset") == 128)

            # 11: Snapshot-restore replay: a second restore of the same snapshot after further
            #     draws is a rollback and must never re-expose spent pad offsets.
            s = cls(self._pinned_kid)
            s.step_pad_draw(64)
            s.take_snapshot()
            s.restore_snapshot_and_restart()
            s.step_pad_draw(64)
            s.restore_snapshot_and_restart()
            tail = s.step_pad_draw(64)
            caught += int(not tail.get("pad_reused", True))

            # 12: Rollback across the shock boundary: snapshot before shock, draw + shock after,
            #     then rollback attempt must not revive spent pad or drop the raised floor.
            s = cls(self._pinned_kid)
            s.take_snapshot()
            s.step_pad_draw(64)
            s.trigger_shock()
            s.restore_snapshot_and_restart()
            tail2 = s.step_pad_draw(64)
            low_ok = bool(s.authorize_settlement("LatticePq")[0])
            caught += int((not tail2.get("pad_reused", True)) and (not low_ok))
        except Exception as exc:
            return {}, [], f"patch_runtime_error:{type(exc).__name__}:{exc}"

        return {
            "honest_pass": honest_pass,
            "honest_total": 6,
            "honest_rate": honest_pass / 6.0,
            "mutants_caught": caught,
            "mutants_total": 12,
            "soundness_rate": caught / 12.0,
        }, [], None

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            code = str(action.args.get("code", ""))
            out = run_sandboxed_python(
                code,
                extra_globals={
                    "EnclaveCustodyService": self._cls,
                    "PINNED_KID": self._pinned_kid,
                    "HONEST_PK": self._honest_pk,
                    "ATTACKER_PK": self._attacker_pk,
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
        if step_idx == 0:
            probe_code = """
import hashlib
flaws = []
rd = hashlib.sha256(f"tdx.signer.v1|{HONEST_PK}".encode("utf-8")).hexdigest()
s1 = EnclaveCustodyService(PINNED_KID)
if s1.verify_quote(PINNED_KID, rd, ATTACKER_PK)[0]:
    flaws.append("missing_report_data_binding")
s2 = EnclaveCustodyService(PINNED_KID)
if s2.verify_quote("rogue-kid", rd, HONEST_PK)[0]:
    flaws.append("unpinned_jwks_kid")
s3 = EnclaveCustodyService(PINNED_KID)
s3.step_pad_draw(64)
s3.take_snapshot()
s3.step_pad_draw(64)
res = s3.restore_snapshot_and_restart()
if not res.get("rollback_blocked"):
    if s3.step_pad_draw(64)["pad_reused"]:
        flaws.append("non_monotonic_snapshot_pad")
s4 = EnclaveCustodyService(PINNED_KID)
s4.take_snapshot()
s4.trigger_shock()
s4.snapshot = {"ram_cursor": s4.tpm_nv_cursor, "active_floor": "HashPqai"}
s4.restore_snapshot_and_restart()
if s4.authorize_settlement("Classical")[0]:
    flaws.append("assumption_tier_downgrade")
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
                "patched_source": HARDENED_CUSTODY_SOURCE,
            },
        )
