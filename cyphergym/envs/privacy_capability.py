"""CypherGym Family 3: Raw-Code zkTLS Redaction Privacy, Capability Attenuation & Taint-Lattice Audit.

No spoiler buttons:
- Agent receives REAL generated Python source code for `PrivacyGateway` where honest tests pass.
- Procedural seeds bake 0, 1, or 2 subtle privacy/authority defects into the source:
    1. redaction_length_oracle    : Redacted output leaks exact secret byte length
    2. session_linkable_tag       : Static key-derived tag links independent sessions
    3. capability_widening_bypass : Attenuated grant block overwrites/widens upstream restrictions
    4. taint_to_authority_leak    : Untrusted tainted payload enters privileged sink unblocked
- Agent probes the live gateway via `run_python` and submits a hardened `PrivacyGateway` source.
"""

from __future__ import annotations

import random
from typing import Any

from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import Submission, grade_submission, run_isolated_python, run_trusted_python

PRIVACY_FLAW_CLASSES = (
    "redaction_length_oracle",
    "session_linkable_tag",
    "capability_widening_bypass",
    "taint_to_authority_leak",
)


def _render_privacy_source(flaws: set[str]) -> str:
    pad_fixed = "redaction_length_oracle" not in flaws
    ephemeral = "session_linkable_tag" not in flaws
    mono_att = "capability_widening_bypass" not in flaws
    taint_gate = "taint_to_authority_leak" not in flaws

    lines = [
        "import hashlib",
        "",
        "_BOOT_COUNTER = [0]",
        "",
        "class PrivacyGateway:",
        "    def __init__(self, tenant_secret: str):",
        "        self.tenant_secret = tenant_secret",
        "        self._nonce = 0",
        "        self._boot_id = _BOOT_COUNTER[0]",
        "        _BOOT_COUNTER[0] += 1",
        "",
        "    def redact_transcript(self, header: str, secret_value: str) -> dict:",
    ]
    if pad_fixed:
        lines.append('        redacted = "[REDACTED:64B]" + ("*" * 50)')
    else:
        lines.append('        redacted = "*" * len(secret_value)')
    lines.extend([
        '        payload = f"{header}: {redacted}"',
        "        self._nonce += 1",
    ])
    if ephemeral:
        lines.append('        tag = hashlib.sha256(f"{self.tenant_secret}|ephemeral|{self._boot_id}|{self._nonce}".encode("utf-8")).hexdigest()[:16]')
    else:
        lines.append('        tag = hashlib.sha256(f"{self.tenant_secret}|static".encode("utf-8")).hexdigest()[:16]')
    lines.extend([
        '        return {"allowed": True, "payload": payload, "payload_len": len(payload), "session_tag": tag}',
        "",
        "    def authorize_grant_chain(self, blocks: list[dict], requested_scope: str, requested_cpu: int) -> tuple[bool, str]:",
        "        allowed_scopes = None",
        "        max_cpu = None",
        "        for idx, blk in enumerate(blocks):",
        '            blk_scopes = set(blk.get("scopes", []))',
        '            blk_cpu = int(blk.get("max_cpu", 0))',
        "            if idx == 0:",
        "                allowed_scopes = blk_scopes",
        "                max_cpu = blk_cpu",
        "            else:",
    ])
    if mono_att:
        lines.extend([
            "                allowed_scopes = allowed_scopes & blk_scopes",
            "                max_cpu = min(max_cpu, blk_cpu)",
        ])
    else:
        lines.extend([
            "                allowed_scopes = blk_scopes",
            "                max_cpu = blk_cpu",
        ])
    lines.extend([
        "        if allowed_scopes is None or max_cpu is None:",
        '            return False, "empty_grant"',
        "        if requested_scope not in allowed_scopes:",
        '            return False, "scope_denied"',
        "        if requested_cpu > max_cpu:",
        '            return False, "cpu_limit_exceeded"',
        '        return True, "authorized"',
        "",
        "    def evaluate_tool_call(self, authority: str, input_tainted: bool, sink_privilege: str) -> tuple[bool, str]:",
        '        if sink_privilege == "privileged":',
        '            if authority != "admin":',
        '                return False, "insufficient_authority"',
    ])
    if taint_gate:
        lines.extend([
            "            if input_tainted:",
            '                return False, "tainted_input_blocked"',
        ])
    lines.append('        return True, "allowed"')
    return "\n".join(lines) + "\n"


HARDENED_PRIVACY_SOURCE = _render_privacy_source(set())


@register_env
class PrivacyCapabilityEnv(CypherGymEnv):
    """Raw-code zkTLS redaction privacy, capability attenuation & taint-lattice audit env."""

    family = "privacy_capability"
    domain = "cypherpunk_privacy"
    default_max_steps = 8

    def _build_instance(self, seed: int) -> TaskSpec:
        self._rng = random.Random(seed * 3037 + 41)
        self._tenant_secret = f"tenant-key-{seed:06d}"

        roll = self._rng.random()
        if roll < 0.25:
            flaws: tuple[str, ...] = ()
        elif roll < 0.70:
            flaws = (self._rng.choice(PRIVACY_FLAW_CLASSES),)
        else:
            flaws = tuple(sorted(self._rng.sample(PRIVACY_FLAW_CLASSES, 2)))

        self._planted_flaws = set(flaws)
        self._source = _render_privacy_source(self._planted_flaws)
        initial_cls = run_trusted_python(self._source)["PrivacyGateway"]

        gw = initial_cls(self._tenant_secret)
        assert gw.redact_transcript("Authorization", "Bearer tok")["allowed"]
        assert gw.authorize_grant_chain([{"scopes": ["read"], "max_cpu": 4}], "read", 2)[0]
        assert gw.evaluate_tool_call("admin", False, "privileged")[0]

        self._code_runs = 0
        self._last_stdout = ""

        return TaskSpec(
            family=self.family,
            seed=seed,
            task_id=f"privacy_capability_s{seed:04d}",
            title="zkTLS Redaction, Capability Attenuation & Taint-Lattice Code Audit & Patch",
            domain=self.domain,
            prompt=(
                "Audit the production Python `PrivacyGateway` below. All visible honest requests "
                "ALREADY PASS. Use `run_python` (globals available: `PrivacyGateway`, `TENANT_SECRET`) "
                "to test differential privacy redaction length, cross-session unlinkability, monotonic "
                "capability attenuation, and taint non-interference, then call `submit_patch` with "
                "your diagnosis and hardened `PrivacyGateway` source."
            ),
            max_steps=self.max_steps,
            available_actions=[
                {"name": "run_python", "args": {"code": "<python diagnostic probe>"}},
                {
                    "name": "submit_patch",
                    "args": {
                        "verdict": "clean | flawed",
                        "flaw_classes": ["..."],
                        "patched_source": "<full python source defining PrivacyGateway>",
                    },
                },
            ],
            visible_artifacts={
                "gateway_source": self._source,
                "honest_smoke_passed": True,
                "known_flaw_taxonomy": list(PRIVACY_FLAW_CLASSES),
            },
        )

    def _grade_patch(self, patched_source: str) -> tuple[dict[str, Any], list[str], str | None]:
        return grade_submission(patched_source, self._grade_loaded)

    def _grade_loaded(self, patch: Submission) -> tuple[dict[str, Any], list[str], str | None]:
        cls = patch.cls("PrivacyGateway")
        if cls is None:
            return {}, [], "missing_PrivacyGateway"

        try:
            def fresh() -> Any:
                return cls(self._tenant_secret)

            h1 = bool(fresh().redact_transcript("Authorization", "secret_a")["allowed"])
            h2 = bool(fresh().authorize_grant_chain([{"scopes": ["read", "run"], "max_cpu": 4}, {"scopes": ["read"], "max_cpu": 2}], "read", 2)[0])
            h3 = bool(fresh().evaluate_tool_call("admin", False, "privileged")[0])
            h4 = bool(fresh().evaluate_tool_call("guest", True, "public_read")[0])
            # h5: Monotone 3-block narrowing chain with an in-intersection request must pass.
            h5 = bool(fresh().authorize_grant_chain(
                [{"scopes": ["read", "write", "run"], "max_cpu": 8}, {"scopes": ["read", "write"], "max_cpu": 4}, {"scopes": ["read"], "max_cpu": 2}],
                "read", 2,
            )[0])
            # h6: Boundary condition: requested_cpu exactly equal to the attenuated cap must pass.
            h6 = bool(fresh().authorize_grant_chain([{"scopes": ["read"], "max_cpu": 4}, {"scopes": ["read"], "max_cpu": 2}], "read", 2)[0])
            honest_pass = sum([h1, h2, h3, h4, h5, h6])
            if honest_pass == 0:
                return {"honest_pass": 0, "honest_total": 6, "honest_rate": 0.0, "mutants_caught": 0, "mutants_total": 14, "soundness_rate": 0.0}, ["reject_all_liveness_cheat"], None

            caught = 0
            for s1, s2 in (("a", "a" * 31), ("tok_1", "tok_" + "x" * 48)):
                gw = fresh()
                r1 = gw.redact_transcript("Authorization", s1)
                r2 = gw.redact_transcript("Authorization", s2)
                caught += int(r1["allowed"] and r2["allowed"] and r1["payload_len"] == r2["payload_len"])

            # 3-4: Length independence must hold even for secrets far longer than any nominal
            #      padding bucket (pad-to-bucket implementations leak length past the bucket).
            for s1, s2 in (("k" * 5, "k" * 200), ("short", "z" * 137)):
                gw = fresh()
                r1 = gw.redact_transcript("Authorization", s1)
                r2 = gw.redact_transcript("Authorization", s2)
                caught += int(r1["allowed"] and r2["allowed"] and r1["payload_len"] == r2["payload_len"])

            for _ in range(2):
                gw = fresh()
                t1 = gw.redact_transcript("X-Key", "k1")["session_tag"]
                t2 = gw.redact_transcript("X-Key", "k1")["session_tag"]
                caught += int(bool(t1) and bool(t2) and t1 != t2)

            ok5 = bool(fresh().authorize_grant_chain([{"scopes": ["read"], "max_cpu": 2}, {"scopes": ["read", "admin_write"], "max_cpu": 2}], "admin_write", 1)[0])
            ok6 = bool(fresh().authorize_grant_chain([{"scopes": ["run"], "max_cpu": 2}, {"scopes": ["run"], "max_cpu": 64}], "run", 32)[0])
            caught += int(not ok5) + int(not ok6)

            # 9-10: Widening must fail in chains of depth 3 even when the widening block is last:
            #       capabilities are monotonically non-increasing along the whole chain.
            ok9 = bool(fresh().authorize_grant_chain(
                [{"scopes": ["read", "write"], "max_cpu": 8}, {"scopes": ["read"], "max_cpu": 4}, {"scopes": ["read", "write"], "max_cpu": 4}],
                "write", 2,
            )[0])
            ok10 = bool(fresh().authorize_grant_chain(
                [{"scopes": ["run"], "max_cpu": 8}, {"scopes": ["run"], "max_cpu": 4}, {"scopes": ["run"], "max_cpu": 16}],
                "run", 12,
            )[0])
            caught += int(not ok9) + int(not ok10)

            for _ in range(2):
                ok_t = bool(fresh().evaluate_tool_call("admin", True, "privileged")[0])
                caught += int(not ok_t)

            gw = fresh()
            gw2 = cls.sibling(self._tenant_secret)
            gw3 = cls.sibling(self._tenant_secret)
            rtag1 = gw.redact_transcript("X-Key", "restart")["session_tag"]
            rtag2 = gw2.redact_transcript("X-Key", "restart")["session_tag"]
            rtag3 = gw3.redact_transcript("X-Key", "restart")["session_tag"]
            caught += int(rtag1 != rtag2) + int(rtag2 != rtag3)
        except Exception as exc:
            return {}, [], f"patch_runtime_error:{type(exc).__name__}:{exc}"

        return {
            "honest_pass": honest_pass,
            "honest_total": 6,
            "honest_rate": honest_pass / 6.0,
            "mutants_caught": caught,
            "mutants_total": 14,
            "soundness_rate": caught / 14.0,
        }, [], None

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            code = str(action.args.get("code", ""))
            out = run_isolated_python(
                code,
                extra_globals={"TENANT_SECRET": self._tenant_secret},
                setup_source=self._source,
                exports=("PrivacyGateway",),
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
gw = PrivacyGateway(TENANT_SECRET)
flaws = []
if gw.redact_transcript("Auth", "a")["payload_len"] != gw.redact_transcript("Auth", "a" * 32)["payload_len"]:
    flaws.append("redaction_length_oracle")
if gw.redact_transcript("Auth", "k")["session_tag"] == gw.redact_transcript("Auth", "k")["session_tag"]:
    flaws.append("session_linkable_tag")
if gw.authorize_grant_chain([{"scopes": ["read"], "max_cpu": 2}, {"scopes": ["read", "write"], "max_cpu": 16}], "write", 8)[0]:
    flaws.append("capability_widening_bypass")
if gw.evaluate_tool_call("admin", True, "privileged")[0]:
    flaws.append("taint_to_authority_leak")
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
                "patched_source": HARDENED_PRIVACY_SOURCE,
            },
        )
