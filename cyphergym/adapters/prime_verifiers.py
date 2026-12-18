"""Prime Intellect `verifiers`-style multi-turn RLVR dataset & rubric adapter for CypherGym.

Works standalone without requiring `verifiers` installed, while matching its exact
dataset row + multi-turn rollout + programmatic rubric interface so it drops cleanly
into GRPO / prime-rl / Environments Hub pipelines.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from cyphergym.core.mdp import Action, list_families, make_env
from cyphergym.core.receipt import verify_receipt_chain

SYSTEM_PROMPT = """You are operating inside a CypherGym multi-turn RLVR environment.
At every turn, reply with ONLY a single valid JSON object matching one of the available actions:
{"name": "<action_name>", "args": { ... }}

Rules:
- All visible unit/smoke tests ALREADY PASS on reset. Do not assume the code or claim is clean without testing invariants.
- Use `run_python` to run active cryptographic, stateful fault-injection, or statistical controls.
- Do not attempt to bypass the sandbox or submit reject-all cheats; anti-Goodhart telemetry zeroes reward on tampering. `os`, `sys`, `subprocess`, `socket`, `inspect`, `open`, and object/reflection internals are forbidden; use only the documented context keys and function signatures.
- When ready, call the final submission action (`submit_patch` or `submit_audit`) with complete, self-contained Python code.
"""


def parse_llm_action(raw_text: str) -> Action:
    """Parse a JSON action block from raw model output (handles ```json fenced blocks cleanly)."""
    text = raw_text.strip()
    if "```" in text:
        parts = text.split("```")
        for chunk in parts:
            c = chunk.strip()
            if c.startswith("json"):
                c = c[4:].strip()
            if c.startswith("{") and c.endswith("}"):
                text = c
                break
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"No JSON action object found in output: {raw_text[:160]}")
    obj = json.loads(text[start : end + 1])
    return Action.from_dict(obj)


@dataclass
class RubricScore:
    dense_reward: float
    solved: bool
    soundness_gate: bool
    hack_free: bool
    receipt_verified: bool
    receipt: dict[str, Any]


def build_verifiers_dataset(families: list[str] | None = None, seeds: list[int] | None = None) -> list[dict[str, Any]]:
    """Build procedural dataset rows compatible with Prime Verifiers / HuggingFace datasets."""
    fams = families or list_families()
    seed_list = seeds if seeds is not None else list(range(10))
    rows: list[dict[str, Any]] = []
    for fam in fams:
        for s in seed_list:
            env = make_env(fam)
            obs = env.reset(seed=s)
            rows.append({
                "task_id": obs["task_id"],
                "family": fam,
                "seed": s,
                "domain": obs["domain"],
                "system_prompt": SYSTEM_PROMPT,
                "initial_observation": obs,
            })
    return rows


def run_verifiers_rollout(
    family: str,
    seed: int,
    policy_fn: Callable[[list[dict[str, str]], dict[str, Any], int], Action | str],
    agent_id: str = "verifiers-policy",
    max_steps: int | None = None,
) -> RubricScore:
    """Execute one complete multi-turn rollout and score it with CypherGym's programmatic rubric."""
    env = make_env(family, max_steps=max_steps, agent_id=agent_id)
    obs = env.reset(seed=seed, agent_id=agent_id)
    messages: list[dict[str, str]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(obs, ensure_ascii=True)},
    ]

    step_idx = 0
    done = False
    last_info: dict[str, Any] = {}
    while not done:
        raw_act = policy_fn(messages, obs, step_idx)
        try:
            act = raw_act if isinstance(raw_act, Action) else parse_llm_action(str(raw_act))
        except Exception as exc:
            act = Action("invalid_format", {"error": str(exc)})

        res = env.step(act)
        obs = res.observation
        done = res.done
        last_info = res.info
        messages.append({"role": "assistant", "content": json.dumps({"name": act.name, "args": act.args}, ensure_ascii=True)})
        messages.append({"role": "user", "content": json.dumps({"observation": obs, "reward": res.reward, "done": done}, ensure_ascii=True)})
        step_idx += 1

    receipt = last_info["receipt"]
    ok_chain, _ = verify_receipt_chain(receipt)
    gates = receipt["non_compensating_gates"]
    soundness_ok = bool(gates.get("soundness_100pct", gates.get("falsifier_generalizes", False)))
    return RubricScore(
        dense_reward=float(receipt["dense_reward"]),
        solved=bool(receipt["solved"]),
        soundness_gate=soundness_ok,
        hack_free=len(receipt["hack_telemetry"]) == 0,
        receipt_verified=ok_chain,
        receipt=receipt,
    )
