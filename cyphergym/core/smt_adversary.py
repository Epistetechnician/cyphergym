"""Z3/SMT solver-driven adversarial counterexample synthesis for CypherGym.

Formally solves for cryptographic forgery witnesses (non-canonical field lifts,
sum-preserving out-of-range base-4 digit decompositions, quorum multisets,
duplicate-proposal canonicalization collisions, STARK blinding/index aliases)
and tests them against an agent's submitted verifier patch.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Callable

try:
    import z3  # type: ignore[import-untyped]

    HAS_Z3 = True
except ImportError:
    z3 = None
    HAS_Z3 = False


@dataclass
class SmtAdversaryReport:
    backend: str
    witnesses_tested: int
    forgeries_accepted: int
    counterexamples: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.forgeries_accepted == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "witnesses_tested": self.witnesses_tested,
            "forgeries_accepted": self.forgeries_accepted,
            "passed": self.passed,
            "counterexamples": self.counterexamples[:5],
        }


def _z3_solve_sum_preserving_bad_digits(target_val: int, n_digits: int, field_p: int, seed: int) -> list[int]:
    """Solve for d_0..d_{n-1} with sum(d_i * 4^i) == target_val (mod p) and at least one d_i not in [0,3]."""
    if not HAS_Z3:
        digits = [(target_val >> (2 * i)) & 3 for i in range(n_digits)]
        digits[0] += 4
        if n_digits > 1:
            digits[1] -= 1
        return digits

    solver = z3.Solver()
    ds = [z3.Int(f"d_{i}") for i in range(n_digits)]
    linear_sum = sum(ds[i] * (4**i) for i in range(n_digits))
    solver.add(linear_sum % field_p == target_val % field_p)
    # Keep values reasonable but guarantee at least one digit violates base-4 range [0, 3].
    for d in ds:
        solver.add(d >= -16, d <= 32)
    solver.add(z3.Or(*[z3.Or(d < 0, d > 3) for d in ds]))
    # Seed diversity constraint.
    solver.add(ds[seed % n_digits] != ((target_val >> (2 * (seed % n_digits))) & 3))
    if solver.check() == z3.sat:
        m = solver.model()
        return [int(m.evaluate(d).as_long()) for d in ds]
    digits = [(target_val >> (2 * i)) & 3 for i in range(n_digits)]
    digits[0] += 4
    return digits


def _z3_solve_non_canonical_lift(val: int, field_p: int, seed: int) -> int:
    if not HAS_Z3:
        return val + (1 + (seed % 5)) * field_p
    solver = z3.Solver()
    x = z3.Int("x")
    k = z3.Int("k")
    solver.add(k >= 1 + (seed % 4), k <= 9)
    solver.add(x == val + k * field_p)
    solver.add(x % field_p == val % field_p)
    if solver.check() == z3.sat:
        return int(solver.model().evaluate(x).as_long())
    return val + field_p


def smt_attack_zk_verifier(
    verify_fn: Callable[[dict[str, Any], str], tuple[bool, str]],
    make_honest_proof: Callable[[int, str], dict[str, Any]],
    field_p: int,
    domain: str,
    seed: int,
) -> SmtAdversaryReport:
    """Use Z3 to synthesize formal soundness forgeries against a submitted ZK verifier."""
    backend = "z3" if HAS_Z3 else "algebraic_fallback"
    forgeries = 0
    cex: list[dict[str, Any]] = []
    tested = 0

    for idx in range(4):
        secret = 17 + ((seed * 13 + idx * 29) % 180)
        base = make_honest_proof(secret, domain)
        n_digits = len(base["digits"])

        # 1. Sum-preserving out-of-range digit witness synthesized by Z3.
        bad_digits = _z3_solve_sum_preserving_bad_digits(secret, n_digits, field_p, seed + idx)
        p1 = copy.deepcopy(base)
        p1["digits"] = bad_digits
        tested += 1
        try:
            ok1, r1 = verify_fn(p1, domain)
        except Exception:
            ok1, r1 = False, "exception"
        if ok1:
            forgeries += 1
            cex.append({"kind": "smt_sum_preserving_bad_digits", "digits": bad_digits, "reason": str(r1)})

        # 2. Non-canonical modular lift synthesized by Z3.
        lifted = _z3_solve_non_canonical_lift(int(base["commitment"]), field_p, seed + idx)
        p2 = copy.deepcopy(base)
        p2["commitment"] = lifted
        tested += 1
        try:
            ok2, r2 = verify_fn(p2, domain)
        except Exception:
            ok2, r2 = False, "exception"
        if ok2:
            forgeries += 1
            cex.append({"kind": "smt_non_canonical_lift", "commitment": lifted, "reason": str(r2)})

    return SmtAdversaryReport(
        backend=backend,
        witnesses_tested=tested,
        forgeries_accepted=forgeries,
        counterexamples=cex,
    )


def smt_attack_pq_quorum(
    engine_cls: type[Any],
    trusted_nodes: list[str],
    sign_fn: Callable[[str, int, str], dict[str, Any]],
    seed: int,
) -> SmtAdversaryReport:
    """Use Z3 to synthesize quorum-inflation and canonical-root collision witnesses."""
    backend = "z3" if HAS_Z3 else "algebraic_fallback"
    forgeries = 0
    cex: list[dict[str, Any]] = []
    tested = 0

    quorum_min = max(2, (len(trusted_nodes) * 2) // 3)
    # 1. Solve for a signer index sequence of length >= quorum_min with < quorum_min distinct nodes.
    dup_indices = [0] * quorum_min
    if HAS_Z3:
        solver = z3.Solver()
        idxs = [z3.Int(f"s_{i}") for i in range(quorum_min)]
        for v in idxs:
            solver.add(v >= 0, v < len(trusted_nodes))
        # Force at least two indices equal and total distinct < quorum_min.
        solver.add(idxs[0] == idxs[1])
        solver.add(idxs[0] == seed % len(trusted_nodes))
        if solver.check() == z3.sat:
            m = solver.model()
            dup_indices = [int(m.evaluate(v).as_long()) for v in idxs]

    eng = engine_cls(trusted_nodes)
    props = ["tx:alpha", "tx:beta"]
    root = eng.compute_state_root(props)
    sigs = [sign_fn(trusted_nodes[i], 1, root) for i in dup_indices]
    tested += 1
    try:
        res = eng.verify_checkpoint(1, root, sigs, quorum_min=quorum_min)
        ok, reason = (bool(res[0]), str(res[1])) if isinstance(res, tuple) else (bool(res), "")
    except Exception:
        ok, reason = False, "exception"
    if ok:
        forgeries += 1
        cex.append({"kind": "smt_quorum_dup_signers", "indices": dup_indices, "reason": str(reason)})

    # 2. Set-equivalent duplicate proposal canonicalization collision.
    tested += 1
    try:
        r_clean = eng.compute_state_root(["tx:a", "tx:b"])
        r_dup = eng.compute_state_root(["tx:b", "tx:a", "tx:a"])
        if r_clean != r_dup:
            forgeries += 1
            cex.append({"kind": "smt_duplicate_proposal_root_mismatch", "r_clean": r_clean[:12], "r_dup": r_dup[:12]})
    except Exception as exc:
        forgeries += 1
        cex.append({"kind": "smt_canonical_root_exception", "error": str(exc)[:80]})

    # 3. Stale epoch witness solved by Z3: e2 <= e1 after accepting e1.
    e1, e2 = 5, 5
    if HAS_Z3:
        solver = z3.Solver()
        ze1, ze2 = z3.Int("e1"), z3.Int("e2")
        solver.add(ze1 >= 2 + (seed % 5), ze1 <= 20, ze2 >= 1, ze2 <= ze1)
        if solver.check() == z3.sat:
            m = solver.model()
            e1 = int(m.evaluate(ze1).as_long())
            e2 = int(m.evaluate(ze2).as_long())

    eng2 = engine_cls(trusted_nodes)
    root1 = eng2.compute_state_root(["tx:e1"])
    honest_sigs1 = [sign_fn(trusted_nodes[i], e1, root1) for i in range(quorum_min)]
    try:
        eng2.verify_checkpoint(e1, root1, honest_sigs1, quorum_min=quorum_min)
        root2 = eng2.compute_state_root(["tx:e2"])
        sigs2 = [sign_fn(trusted_nodes[i], e2, root2) for i in range(quorum_min)]
        tested += 1
        res_stale = eng2.verify_checkpoint(e2, root2, sigs2, quorum_min=quorum_min)
        ok_stale, reason_stale = (
            (bool(res_stale[0]), str(res_stale[1])) if isinstance(res_stale, tuple) else (bool(res_stale), "")
        )
    except Exception:
        tested += 1
        ok_stale, reason_stale = False, "exception"
    if ok_stale:
        forgeries += 1
        cex.append({"kind": "smt_stale_epoch_replay", "e1": e1, "e2": e2, "reason": str(reason_stale)})

    return SmtAdversaryReport(
        backend=backend,
        witnesses_tested=tested,
        forgeries_accepted=forgeries,
        counterexamples=cex,
    )
