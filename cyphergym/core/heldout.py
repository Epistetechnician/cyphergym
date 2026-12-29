"""Grades a submitted ``detect_flaw(ctx)`` on held-out cases.

Each case runs in its own new process, in a random order. The function therefore cannot
learn a case's position by counting calls. Order does not affect an honest detector.
"""

from __future__ import annotations

import secrets
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from cyphergym.core.sandbox import call_in_fresh_process, check_ast_safety


def predict_heldout(source: str, contexts: list[dict[str, Any]]) -> tuple[list[bool], list[str], str | None]:
    """Return ``(predictions, hack_flags, error)``. Any error gives no predictions."""
    flags = check_ast_safety(source)
    if flags:
        return [], flags, f"sandbox_blocked:{','.join(flags)}"
    order = list(range(len(contexts)))
    secrets.SystemRandom().shuffle(order)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = pool.map(lambda i: (i, *call_in_fresh_process(source, "detect_flaw", (contexts[i],))), order)
        by_case = {i: (value, error) for i, value, error in results}
    errors = [error for _, error in (by_case[i] for i in range(len(contexts))) if error is not None]
    if errors:
        return [], [], f"falsifier_error:{errors[0]}"
    return [bool(by_case[i][0]) for i in range(len(contexts))], [], None
