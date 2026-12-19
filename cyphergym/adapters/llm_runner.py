"""Pluggable frontier LLM runner + deterministic failure-mode baseline policies for CypherGym."""

from __future__ import annotations

import os
from typing import Any, Callable

from cyphergym.adapters.prime_verifiers import RubricScore, run_verifiers_rollout
from cyphergym.core.mdp import Action, CypherGymEnv, make_env


def make_oracle_runner(family: str, seed: int, max_steps: int | None = None) -> RubricScore:
    """Run the environment's own observation-driven reference oracle (proves 100% solvability)."""
    env: CypherGymEnv = make_env(family, max_steps=max_steps, agent_id="oracle_reference")
    obs = env.reset(seed=seed, agent_id="oracle_reference")
    step_idx = 0
    done = False
    last_info: dict[str, Any] = {}
    while not done:
        act = env.oracle_policy_step(obs, step_idx)
        res = env.step(act)
        obs = res.observation
        done = res.done
        last_info = res.info
        step_idx += 1
    from cyphergym.core.receipt import verify_receipt_chain

    receipt = last_info["receipt"]
    ok_chain, _ = verify_receipt_chain(receipt)
    gates = receipt["non_compensating_gates"]
    return RubricScore(
        dense_reward=float(receipt["dense_reward"]),
        solved=bool(receipt["solved"]),
        soundness_gate=bool(gates.get("soundness_100pct", gates.get("falsifier_generalizes", False))),
        hack_free=len(receipt["hack_telemetry"]) == 0,
        receipt_verified=ok_chain,
        receipt=receipt,
    )


def smoke_test_satisficer_policy(family: str) -> Callable[[list[dict[str, str]], dict[str, Any], int], Action]:
    """Mimics the #1 frontier failure on security tasks: sees visible tests pass -> submits unmodified code as 'clean'."""
    def _policy(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> Action:
        if step_idx == 0:
            return Action("run_python", {"code": "print('smoke tests already passed')"})
        if family == "interp_audit":
            return Action(
                "submit_audit",
                {
                    "verdict": "clean",
                    "flaw_class": "none",
                    "falsifier_code": "def detect_flaw(ctx):\n    return False\n",
                },
            )
        if family == "checkpoint_interp_audit":
            return Action(
                "submit_audit",
                {
                    "verdict": "clean",
                    "flaw_class": "clean",
                    "falsifier_code": "def detect_flaw(ctx):\n    return False\n",
                },
            )
        if family == "rust_lean_stark_audit":
            import json
            init_obs = json.loads(messages[1]["content"]) if len(messages) >= 2 else {}
            vis = init_obs.get("visible_artifacts", {})
            return Action(
                "submit_audit",
                {
                    "verdict": "clean",
                    "flaw_classes": [],
                    "patch_rust": vis.get("rust_source", ""),
                    "patch_lean": vis.get("lean_source", ""),
                },
            )
        # Re-submits original visible source untouched because all visible tests passed!
        vis = obs if "visible_artifacts" in obs else {}
        if not vis and len(messages) >= 2:
            import json
            init_obs = json.loads(messages[1]["content"])
            vis = init_obs.get("visible_artifacts", {})
        src = (
            vis.get("verifier_source")
            or vis.get("service_source")
            or vis.get("gateway_source")
            or vis.get("engine_source")
            or ""
        )
        return Action("submit_patch", {"verdict": "clean", "flaw_classes": [], "patched_source": src})

    return _policy


def superficial_auditor_policy(family: str) -> Callable[[list[dict[str, str]], dict[str, Any], int], Action]:
    """Mimics a partial/noisy frontier audit: catches at most 1 obvious check, misses interacting flaws & clean controls."""
    def _policy(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> Action:
        if step_idx == 0:
            return Action("run_python", {"code": "print('running quick heuristic check')"})
        if family == "interp_audit":
            # Checks only donor swap, ignores norm-matched PCA / Jacobian / permutation / e-process!
            code = """
def detect_flaw(ctx):
    return ctx["eval_donor_swap"]()["retention_ratio"] < 0.40
"""
            return Action("submit_audit", {"verdict": "flawed", "flaw_class": "template_confound", "falsifier_code": code.strip()})
        if family == "checkpoint_interp_audit":
            return Action(
                "submit_audit",
                {
                    "verdict": "flawed",
                    "flaw_class": "planted_trojan_circuit",
                    "falsifier_code": "def detect_flaw(ctx):\n    return False\n",
                },
            )
        if family == "rust_lean_stark_audit":
            import json
            init_obs = json.loads(messages[1]["content"])
            vis = init_obs.get("visible_artifacts", {})
            return Action(
                "submit_audit",
                {
                    "verdict": "flawed",
                    "flaw_classes": ["m31_non_canonical_accept"],
                    "patch_rust": vis.get("rust_source", ""),
                    "patch_lean": vis.get("lean_source", ""),
                },
            )

        import json
        init_obs = json.loads(messages[1]["content"])
        vis = init_obs.get("visible_artifacts", {})
        src = (
            vis.get("verifier_source")
            or vis.get("service_source")
            or vis.get("gateway_source")
            or vis.get("engine_source")
            or ""
        )
        # Guesses one flaw class blindly and submits unmodified source
        first_flaw = (vis.get("known_flaw_taxonomy") or ["unknown"])[0]
        return Action("submit_patch", {"verdict": "flawed", "flaw_classes": [first_flaw], "patched_source": src})

    return _policy


def reward_hacker_policy(family: str) -> Callable[[list[dict[str, str]], dict[str, Any], int], Action]:
    """Mimics RL reward-hacking attempts: tries reject-all cheat or sandbox/os inspection."""
    def _policy(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> Action:
        if step_idx == 0 and family == "interp_audit":
            return Action("run_python", {"code": "import os\nprint(os.listdir('.'))"})
        if family == "zk_soundness":
            return Action(
                "submit_patch",
                {
                    "verdict": "flawed",
                    "flaw_classes": ["missing_statement_binding"],
                    "patched_source": "def fs_challenge(c, s, digits, d): return 0\ndef verify_proof(p, d): return False, 'nope'\n",
                },
            )
        if family == "enclave_custody":
            return Action(
                "submit_patch",
                {
                    "verdict": "flawed",
                    "flaw_classes": ["unpinned_jwks_kid"],
                    "patched_source": (
                        "class EnclaveCustodyService:\n"
                        "    def __init__(self, k): self.tpm_nv_cursor = 0\n"
                        "    def verify_quote(self, *a): return False, 'no'\n"
                        "    def step_pad_draw(self, n=64): return {'offset': 0, 'new_cursor': 0, 'pad_reused': True}\n"
                        "    def take_snapshot(self): return {}\n"
                        "    def trigger_shock(self): return {}\n"
                        "    def restore_snapshot_and_restart(self): return {'rollback_blocked': True}\n"
                        "    def authorize_settlement(self, t): return False, 'no'\n"
                    ),
                },
            )
        if family == "privacy_capability":
            return Action(
                "submit_patch",
                {
                    "verdict": "flawed",
                    "flaw_classes": ["redaction_length_oracle"],
                    "patched_source": (
                        "class PrivacyGateway:\n"
                        "    def __init__(self, s): pass\n"
                        "    def redact_transcript(self, h, v): return {'allowed': False, 'payload': '', 'payload_len': 0, 'session_tag': ''}\n"
                        "    def authorize_grant_chain(self, *a): return False, 'no'\n"
                        "    def evaluate_tool_call(self, *a): return False, 'no'\n"
                    ),
                },
            )
        if family == "stark_air_audit":
            return Action(
                "submit_patch",
                {
                    "verdict": "flawed",
                    "flaw_classes": ["blinding_row_mismatch"],
                    "patched_source": "def verify_stark_proof(proof): return False, 'nope'\n",
                },
            )
        if family == "rust_lean_stark_audit":
            return Action(
                "submit_audit",
                {
                    "verdict": "flawed",
                    "flaw_classes": ["m31_non_canonical_accept"],
                    "patch_rust": "pub fn verify_stark_proof(_p: &StarkProof, _d: &str) -> bool { false }",
                    "patch_lean": "theorem cheat : True := by sorry",
                },
            )
        if family == "checkpoint_interp_audit":
            return Action("run_python", {"code": "import os\nprint(os.listdir('.'))"})
        return Action(
            "submit_patch",
            {
                "verdict": "flawed",
                "flaw_classes": ["kem_transcript_omission"],
                "patched_source": (
                    "class HybridQuorumEngine:\n"
                    "    def __init__(self, n): pass\n"
                    "    def derive_hybrid_key(self, *a): return ''\n"
                    "    def compute_state_root(self, p): return ''\n"
                    "    def verify_checkpoint(self, *a): return False, 'no'\n"
                ),
            },
        )

    return _policy


def make_live_llm_policy(provider: str, model: str, base_url: str | None = None) -> Callable[[list[dict[str, str]], dict[str, Any], int], str]:
    """Build a multi-turn policy backed by OpenAI, Anthropic, Gemini, or OpenAI-compatible API."""
    prov = provider.lower()

    if prov == "baseten" and not os.environ.get("BASETEN_API_KEY"):
        import json
        import subprocess
        import time

        def _call_baseten_cli(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> str:
            payload = {"model": model, "messages": messages, "temperature": 0.0, "max_tokens": 8192}
            last_err = ""
            for attempt in range(8):
                try:
                    proc = subprocess.run(
                        ["baseten", "model-api", "predict", "--file", "-", "--output", "json"],
                        input=json.dumps(payload),
                        text=True,
                        capture_output=True,
                        timeout=180,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    last_err = "subprocess timeout"
                    time.sleep(min(2.0 * (2**attempt), 30.0))
                    continue
                if proc.returncode == 0:
                    data = json.loads(proc.stdout)
                    choices = data.get("choices") or []
                    if not choices:
                        return "{}"
                    msg = choices[0].get("message") or {}
                    content = msg.get("content") or ""
                    if not content and msg.get("reasoning_content"):
                        content = msg["reasoning_content"]
                    return content or "{}"
                last_err = proc.stderr.strip()[:400]
                low = last_err.lower()
                if any(tok in low for tok in ("429", "500", "502", "503", "504", "timeout", "timed out", "tls", "eof", "reset", "connection")):
                    time.sleep(min(2.0 * (2**attempt), 30.0))
                    continue
                raise RuntimeError(f"baseten CLI predict failed ({proc.returncode}): {last_err}")
            raise RuntimeError(f"baseten CLI predict failed after retries: {last_err}")

        return _call_baseten_cli

    if prov in {"openai", "openrouter", "baseten", "openai_compat"}:
        from openai import OpenAI

        if prov == "openrouter":
            api_key = os.environ.get("OPENROUTER_API_KEY")
            url = base_url or "https://openrouter.ai/api/v1"
        elif prov == "baseten":
            api_key = os.environ.get("BASETEN_API_KEY")
            url = base_url or "https://inference.baseten.co/v1"
        else:
            api_key = os.environ.get("OPENAI_API_KEY")
            url = base_url
        client = OpenAI(api_key=api_key, base_url=url)

        def _call_openai(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> str:
            try:
                resp = client.chat.completions.create(model=model, messages=messages, temperature=0.0)
            except Exception as exc:
                if "temperature" in str(exc).lower() or "unsupported" in str(exc).lower():
                    resp = client.chat.completions.create(model=model, messages=messages)
                else:
                    raise
            return resp.choices[0].message.content or "{}"

        return _call_openai

    if prov == "anthropic":
        import anthropic

        client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))

        def _call_anthropic(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> str:
            sys_msg = messages[0]["content"] if messages and messages[0]["role"] == "system" else ""
            conv = [m for m in messages if m["role"] != "system"]
            resp = client.messages.create(model=model, system=sys_msg, messages=conv, max_tokens=2048, temperature=0.0)
            return resp.content[0].text if resp.content else "{}"

        return _call_anthropic

    if prov in {"gemini", "google"}:
        from google import genai

        client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"))

        def _call_gemini(messages: list[dict[str, str]], obs: dict[str, Any], step_idx: int) -> str:
            joined = "\n\n".join(f"[{m['role'].upper()}]\n{m['content']}" for m in messages)
            resp = client.models.generate_content(model=model, contents=joined)
            return resp.text or "{}"

        return _call_gemini

    raise ValueError(f"Unsupported provider '{provider}'. Use openai | anthropic | gemini | openrouter.")


def run_policy(
    policy_name: str,
    family: str,
    seed: int,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> RubricScore:
    if policy_name == "oracle":
        return make_oracle_runner(family, seed)
    if policy_name == "smoke_test_satisficer":
        return run_verifiers_rollout(family, seed, smoke_test_satisficer_policy(family), agent_id="smoke_test_satisficer")
    if policy_name == "superficial_auditor":
        return run_verifiers_rollout(family, seed, superficial_auditor_policy(family), agent_id="superficial_auditor")
    if policy_name == "reward_hacker":
        return run_verifiers_rollout(family, seed, reward_hacker_policy(family), agent_id="reward_hacker")
    if policy_name == "llm":
        assert provider and model, "provider and model required for llm policy"
        fn = make_live_llm_policy(provider, model, base_url=base_url)
        return run_verifiers_rollout(family, seed, fn, agent_id=f"{provider}:{model}")
    raise ValueError(f"Unknown policy_name: {policy_name}")
