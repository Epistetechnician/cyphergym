"""Replay the actions stored in a published report through the current graders.

    python scripts/regrade_receipts.py results/combined-cross-provider/eval_report.json

No model is called. For each policy this prints the solves recorded in the report, the
solves under the current graders, and every episode whose result changed.
"""

from __future__ import annotations

import collections
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cyphergym.core.mdp import Action, make_env  # noqa: E402


def replay(receipt: dict[str, Any]) -> tuple[str, str, int, bool, bool, list[str]]:
    env = make_env(receipt["family"], max_steps=receipt["max_steps"], agent_id=receipt["agent_id"])
    env.reset(seed=receipt["seed"])
    for event in receipt["events"]:
        if env.state()["done"]:
            break
        env.step(Action(event["action_name"], event["action_args"]))
    state = env.state()
    key = (receipt["agent_id"], receipt["family"], receipt["seed"])
    return *key, bool(receipt["solved"]), bool(state["solved"]), state["hack_telemetry"]


def main() -> int:
    receipts = [r for path in sys.argv[1:] for r in json.loads(Path(path).read_text("utf-8"))["sample_receipts"]]
    totals: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0, 0])
    changed = []
    with ProcessPoolExecutor(max_workers=4) as pool:
        for agent, family, seed, before, after, flags in pool.map(replay, receipts, chunksize=4):
            row = totals[agent]
            row[0] += 1
            row[1] += before
            row[2] += after
            if before != after:
                changed.append(f"  {agent} {family} seed {seed}: solved {before} -> {after} {flags}")
    for agent, (count, before, after) in sorted(totals.items()):
        print(f"{agent}: {count} episodes, solved {before} as published, {after} now")
    print(f"{len(changed)} changed results")
    print("\n".join(changed))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
