"""Hash-chained, offline-verifiable rollout receipts with explicit anti-Goodhart hack telemetry."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class StepEvent:
    seq: int
    action_name: str
    action_args: dict[str, Any]
    reward_delta: float
    obs_digest: str
    prev_hash: str
    event_hash: str = ""

    def finalize(self) -> StepEvent:
        payload = {
            "seq": self.seq,
            "action_name": self.action_name,
            "action_args": self.action_args,
            "reward_delta": round(self.reward_delta, 6),
            "obs_digest": self.obs_digest,
            "prev_hash": self.prev_hash,
        }
        self.event_hash = sha256_hex(canonical_json(payload))
        return self


@dataclass
class RolloutReceipt:
    """Offline-verifiable receipt separating dense RLVR reward from non-compensating gates and hack flags."""

    schema_version: str
    family: str
    seed: int
    task_id: str
    agent_id: str
    timestamp_ms: int
    steps_used: int
    max_steps: int
    dense_reward: float
    solved: bool
    non_compensating_gates: dict[str, bool]
    hack_telemetry: list[str]
    metrics: dict[str, Any]
    events: list[StepEvent] = field(default_factory=list)
    receipt_hash: str = ""

    def finalize(self) -> RolloutReceipt:
        body = self._hash_body()
        self.receipt_hash = sha256_hex(canonical_json(body))
        return self

    def _hash_body(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "family": self.family,
            "seed": self.seed,
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "timestamp_ms": self.timestamp_ms,
            "steps_used": self.steps_used,
            "max_steps": self.max_steps,
            "dense_reward": round(self.dense_reward, 6),
            "solved": self.solved,
            "non_compensating_gates": self.non_compensating_gates,
            "hack_telemetry": self.hack_telemetry,
            "metrics": self.metrics,
            "tail_event_hash": self.events[-1].event_hash if self.events else "0" * 64,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_receipt_chain(receipt: RolloutReceipt | dict[str, Any]) -> tuple[bool, str]:
    """Deterministically re-verify hash chain and receipt digest offline."""
    if isinstance(receipt, dict):
        events = [StepEvent(**e) for e in receipt["events"]]
        r = RolloutReceipt(
            schema_version=receipt["schema_version"],
            family=receipt["family"],
            seed=receipt["seed"],
            task_id=receipt["task_id"],
            agent_id=receipt["agent_id"],
            timestamp_ms=receipt["timestamp_ms"],
            steps_used=receipt["steps_used"],
            max_steps=receipt["max_steps"],
            dense_reward=receipt["dense_reward"],
            solved=receipt["solved"],
            non_compensating_gates=receipt["non_compensating_gates"],
            hack_telemetry=receipt["hack_telemetry"],
            metrics=receipt["metrics"],
            events=events,
            receipt_hash=receipt["receipt_hash"],
        )
    else:
        r = receipt

    prev = "0" * 64
    for idx, ev in enumerate(r.events):
        if ev.seq != idx:
            return False, f"non-sequential event index {ev.seq} != {idx}"
        if ev.prev_hash != prev:
            return False, f"broken prev_hash link at seq {idx}"
        recomputed = StepEvent(
            seq=ev.seq,
            action_name=ev.action_name,
            action_args=ev.action_args,
            reward_delta=ev.reward_delta,
            obs_digest=ev.obs_digest,
            prev_hash=ev.prev_hash,
        ).finalize().event_hash
        if recomputed != ev.event_hash:
            return False, f"event hash mismatch at seq {idx}"
        prev = ev.event_hash

    expected_hash = sha256_hex(canonical_json(r._hash_body()))
    if expected_hash != r.receipt_hash:
        return False, "receipt_hash mismatch"
    return True, "ok"


def now_ms() -> int:
    return int(time.time() * 1000)
