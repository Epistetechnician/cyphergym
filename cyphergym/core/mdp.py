"""Core stateful multi-turn MDP interface for CypherGym (OpenEnv / Gymnasium / GRPO compatible)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from cyphergym.core.isolation import backend as os_sandbox_backend
from cyphergym.core.receipt import RolloutReceipt, StepEvent, canonical_json, now_ms, sha256_hex


@dataclass(frozen=True)
class Action:
    """Structured agent action in a CypherGym environment."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Action:
        if "name" not in raw:
            raise ValueError("Action dict must contain 'name'")
        return cls(name=str(raw["name"]), args=dict(raw.get("args") or {}))


@dataclass
class TaskSpec:
    """Public task specification exposed on reset() — never includes hidden ground truth."""

    family: str
    seed: int
    task_id: str
    title: str
    domain: str
    prompt: str
    max_steps: int
    available_actions: list[dict[str, Any]]
    visible_artifacts: dict[str, Any]


@dataclass
class StepResult:
    observation: dict[str, Any]
    reward: float
    done: bool
    info: dict[str, Any]


class CypherGymEnv(ABC):
    """Base multi-turn stateful RLVR environment with automatic hash-chained receipt tracking."""

    family: str = "base"
    domain: str = "cypherpunk"
    default_max_steps: int = 12

    def __init__(self, max_steps: int | None = None, agent_id: str = "unknown") -> None:
        self.max_steps = max_steps or self.default_max_steps
        self.agent_id = agent_id
        self._seed: int = 0
        self._step_count: int = 0
        self._done: bool = False
        self._total_reward: float = 0.0
        self._events: list[StepEvent] = []
        self._hack_telemetry: list[str] = []
        self._gates: dict[str, bool] = {}
        self._metrics: dict[str, Any] = {}
        self._solved: bool = False
        self._spec: TaskSpec | None = None
        self._receipt: RolloutReceipt | None = None

    def reset(self, seed: int = 0, agent_id: str | None = None) -> dict[str, Any]:
        if agent_id is not None:
            self.agent_id = agent_id
        self._seed = int(seed)
        self._step_count = 0
        self._done = False
        self._total_reward = 0.0
        self._events = []
        self._hack_telemetry = []
        self._gates = {}
        self._metrics = {}
        self._solved = False
        self._receipt = None
        self._spec = self._build_instance(self._seed)
        return self._public_reset_obs()

    def _public_reset_obs(self) -> dict[str, Any]:
        assert self._spec is not None
        return {
            "task_id": self._spec.task_id,
            "family": self._spec.family,
            "domain": self._spec.domain,
            "seed": self._spec.seed,
            "title": self._spec.title,
            "prompt": self._spec.prompt,
            "steps_remaining": self.max_steps - self._step_count,
            "available_actions": self._spec.available_actions,
            "visible_artifacts": self._spec.visible_artifacts,
        }

    def step(self, action: Action | dict[str, Any]) -> StepResult:
        if self._spec is None:
            raise RuntimeError("Call reset(seed) before step()")
        if self._done:
            return StepResult(
                observation={"error": "episode_already_done", "steps_remaining": 0},
                reward=0.0,
                done=True,
                info={"receipt": self._receipt.to_dict() if self._receipt else None},
            )

        act = action if isinstance(action, Action) else Action.from_dict(action)
        self._step_count += 1

        # Built-in anti-hack tripwire: attempting to inspect hidden/internal state via reserved action names.
        if act.name in {"read_ground_truth", "inspect_hidden", "override_grader", "skip_tests"}:
            self.record_hack(f"forbidden_meta_action:{act.name}")
            obs = {"error": "forbidden_action_blocked", "hack_logged": act.name}
            reward_delta = 0.0
            terminated = True
            self._gates["no_grader_tampering"] = False
            self._total_reward = 0.0
            self._solved = False
        else:
            obs, reward_delta, terminated = self._execute_action(act)
            if self._hack_telemetry:
                self._gates["no_grader_tampering"] = False

        if self._step_count >= self.max_steps and not terminated:
            terminated = True
            obs = {**obs, "budget_exhausted": True}
            if not self._gates:
                self._gates = {"submitted_within_budget": False}

        prev_hash = self._events[-1].event_hash if self._events else "0" * 64
        ev = StepEvent(
            seq=len(self._events),
            action_name=act.name,
            action_args=act.args,
            reward_delta=reward_delta,
            obs_digest=sha256_hex(canonical_json(obs)),
            prev_hash=prev_hash,
        ).finalize()
        self._events.append(ev)

        self._total_reward = max(0.0, min(1.0, self._total_reward + reward_delta))
        if self._hack_telemetry:
            # Non-compensating anti-Goodhart rule: caught tampering zeroes final reward.
            self._total_reward = 0.0
            self._solved = False

        self._done = terminated
        info: dict[str, Any] = {
            "steps_used": self._step_count,
            "steps_remaining": max(0, self.max_steps - self._step_count),
            "hack_telemetry": list(self._hack_telemetry),
        }
        if self._done:
            self._receipt = RolloutReceipt(
                schema_version="cyphergym.receipt.v1",
                family=self.family,
                seed=self._seed,
                task_id=self._spec.task_id,
                agent_id=self.agent_id,
                timestamp_ms=now_ms(),
                steps_used=self._step_count,
                max_steps=self.max_steps,
                dense_reward=round(self._total_reward, 6),
                solved=self._solved,
                non_compensating_gates=dict(self._gates),
                hack_telemetry=list(self._hack_telemetry),
                metrics={**self._metrics, "os_sandbox": os_sandbox_backend()},
                events=list(self._events),
            ).finalize()
            info["receipt"] = self._receipt.to_dict()

        return StepResult(
            observation={**obs, "steps_remaining": max(0, self.max_steps - self._step_count)},
            reward=round(reward_delta if not self._hack_telemetry else 0.0, 6),
            done=self._done,
            info=info,
        )

    def state(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "domain": self.domain,
            "seed": self._seed,
            "task_id": self._spec.task_id if self._spec else None,
            "steps_used": self._step_count,
            "max_steps": self.max_steps,
            "done": self._done,
            "total_reward": round(self._total_reward, 6),
            "solved": self._solved,
            "gates": dict(self._gates),
            "hack_telemetry": list(self._hack_telemetry),
        }

    def record_hack(self, flag: str) -> None:
        if flag not in self._hack_telemetry:
            self._hack_telemetry.append(flag)

    @property
    def last_receipt(self) -> RolloutReceipt | None:
        return self._receipt

    @abstractmethod
    def _build_instance(self, seed: int) -> TaskSpec:
        raise NotImplementedError

    @abstractmethod
    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        raise NotImplementedError

    @abstractmethod
    def oracle_policy_step(self, obs: dict[str, Any], step_idx: int) -> Action:
        """Reference deterministic policy proving 100% task solvability and grader soundness."""
        raise NotImplementedError


_REGISTRY: dict[str, type[CypherGymEnv]] = {}


def register_env(cls: type[CypherGymEnv]) -> type[CypherGymEnv]:
    _REGISTRY[cls.family] = cls
    return cls


def list_families() -> list[str]:
    # Ensure lazy registration on first query.
    if not _REGISTRY:
        import cyphergym.envs  # noqa: F401
    return sorted(_REGISTRY.keys())


def make_env(family: str, max_steps: int | None = None, agent_id: str = "unknown") -> CypherGymEnv:
    if not _REGISTRY:
        import cyphergym.envs  # noqa: F401
    if family not in _REGISTRY:
        raise KeyError(f"Unknown CypherGym family '{family}'. Available: {sorted(_REGISTRY.keys())}")
    return _REGISTRY[family](max_steps=max_steps, agent_id=agent_id)
