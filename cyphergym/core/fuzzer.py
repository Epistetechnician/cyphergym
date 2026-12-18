"""Randomized property-based / adversarial fuzzing counterexample synthesizers.

Prevents static-mutant overfitting by generating fresh, seed-derived adversarial
witnesses on every patch evaluation and recording concrete counterexamples in receipts.
"""

from __future__ import annotations

import copy
import random
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class FuzzReport:
    trials: int
    failures: int
    counterexamples: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.failures == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "trials": self.trials,
            "failures": self.failures,
            "passed": self.passed,
            "counterexamples": self.counterexamples[:5],
        }


def fuzz_zk_verifier(
    verify_fn: Callable[[dict[str, Any], str], tuple[bool, str]],
    make_honest_proof: Callable[[int, str], dict[str, Any]],
    field_p: int,
    domain: str,
    seed: int,
    n_trials: int = 40,
) -> FuzzReport:
    """Synthesize randomized soundness forgeries against a submitted ZK verifier."""
    rng = random.Random(seed ^ 0x5A11_F022)
    failures = 0
    cex: list[dict[str, Any]] = []

    for i in range(n_trials):
        base = make_honest_proof(rng.randint(1, 250), domain)
        mode = i % 6
        p = copy.deepcopy(base)
        kind = ""
        if mode == 0:
            kind = "non_canonical_field"
            k = rng.randint(1, 7)
            fld = rng.choice(["statement", "commitment", "response"])
            p[fld] = int(p[fld]) + k * field_p
        elif mode == 1:
            kind = "type_confused_digit"
            idx = rng.randrange(len(p["digits"]))
            d = p["digits"][idx]
            p["digits"][idx] = rng.choice([bool(d % 2), float(d)])
        elif mode == 2:
            kind = "out_of_range_digit"
            idx = rng.randrange(len(p["digits"]))
            p["digits"][idx] = rng.choice([-1, 4, 5, 7, field_p - 1])
        elif mode == 3:
            kind = "statement_tamper"
            p["statement"] = (int(p["statement"]) + rng.randint(1, field_p - 1)) % field_p
        elif mode == 4:
            kind = "digit_length_padding"
            p["digits"] = list(p["digits"]) + [0] * rng.randint(1, 3)
        else:
            kind = "domain_confusion"
            bad_dom = f"{domain}-alt-{rng.randint(1, 999)}"
            try:
                ok, _ = verify_fn(p, bad_dom)
            except Exception:
                ok = False
            if ok:
                failures += 1
                cex.append({"trial": i, "kind": kind, "bad_domain": bad_dom})
            continue

        try:
            ok, reason = verify_fn(p, domain)
        except Exception:
            ok, reason = False, "exception"
        if ok:
            failures += 1
            cex.append({"trial": i, "kind": kind, "reason": str(reason)})

    return FuzzReport(trials=n_trials, failures=failures, counterexamples=cex)


def fuzz_pq_quorum(
    engine_cls: type[Any],
    trusted_nodes: list[str],
    sign_fn: Callable[[str, int, str], dict[str, Any]],
    seed: int,
    n_trials: int = 32,
) -> FuzzReport:
    """Synthesize randomized canonicalization, duplicate-signer, and KEM-binding attacks."""
    rng = random.Random(seed ^ 0x99A0_F022)
    failures = 0
    cex: list[dict[str, Any]] = []

    for i in range(n_trials):
        eng = engine_cls(list(trusted_nodes))
        mode = i % 4
        if mode == 0:
            # Set-semantics canonicalization: duplicates & order permutations MUST produce identical root
            base_props = [f"tx:{rng.randint(1, 999)}:{j}" for j in range(rng.randint(2, 5))]
            dup_props = list(base_props) + [rng.choice(base_props) for _ in range(rng.randint(1, 3))]
            rng.shuffle(dup_props)
            try:
                r1 = eng.compute_state_root(base_props)
                r2 = eng.compute_state_root(dup_props)
                if not r1 or r1 != r2:
                    failures += 1
                    cex.append({"trial": i, "kind": "duplicate_proposal_canonicalization", "base": base_props, "dup": dup_props})
            except Exception as exc:
                failures += 1
                cex.append({"trial": i, "kind": "duplicate_proposal_exception", "error": str(exc)})
        elif mode == 1:
            # Distinct proposal sets MUST NOT collide (including concatenation boundary collisions)
            a, b = f"p{rng.randint(1, 9)}", f"{rng.randint(10, 99)}"
            set1 = [a + b, "z"]
            set2 = [a, b + "z"]
            try:
                r1 = eng.compute_state_root(set1)
                r2 = eng.compute_state_root(set2)
                if r1 == r2:
                    failures += 1
                    cex.append({"trial": i, "kind": "delimiter_collision", "set1": set1, "set2": set2})
            except Exception as exc:
                failures += 1
                cex.append({"trial": i, "kind": "delimiter_collision_exception", "error": str(exc)})
        elif mode == 2:
            # KEM transcript omission: changing kem_ct must change derived hybrid key
            ss_c = f"c-{rng.randint(1, 99999)}"
            ss_p = f"pq-{rng.randint(1, 99999)}"
            kct1 = f"mlkem-ct-{rng.randint(1, 99999)}"
            kct2 = kct1 + "-tampered"
            hh = f"hh-{rng.randint(1, 99999)}"
            try:
                k1 = eng.derive_hybrid_key(ss_c, ss_p, kct1, hh)
                k2 = eng.derive_hybrid_key(ss_c, ss_p, kct2, hh)
                if not k1 or k1 == k2:
                    failures += 1
                    cex.append({"trial": i, "kind": "kem_transcript_unbound"})
            except Exception as exc:
                failures += 1
                cex.append({"trial": i, "kind": "kem_exception", "error": str(exc)})
        else:
            # Duplicate signer quorum bypass: repeating same trusted signer must never satisfy quorum
            signer = rng.choice(trusted_nodes)
            r = eng.compute_state_root([f"tx-f-{i}"])
            s = sign_fn(signer, 2, r)
            try:
                ok, _ = eng.verify_checkpoint(2, r, [s, s])
            except Exception:
                ok = False
            if ok:
                failures += 1
                cex.append({"trial": i, "kind": "duplicate_signer_quorum_bypass", "signer": signer})

    return FuzzReport(trials=n_trials, failures=failures, counterexamples=cex)


def fuzz_privacy_gateway(
    gw_cls: type[Any],
    seed: int,
    n_trials: int = 32,
) -> FuzzReport:
    """Synthesize randomized redaction-length, unlinkability, and grant-widening probes."""
    rng = random.Random(seed ^ 0x771C_F022)
    failures = 0
    cex: list[dict[str, Any]] = []
    gw = gw_cls("fuzz-secret-salt")

    for i in range(n_trials):
        mode = i % 3
        if mode == 0:
            s1 = "A" * rng.randint(4, 16)
            s2 = "B" * rng.randint(32, 96)
            try:
                r1 = gw.redact_transcript(f"sess-{i}-a", {"secret": s1, "public": "ok"})
                r2 = gw.redact_transcript(f"sess-{i}-b", {"secret": s2, "public": "ok"})
                if r1.get("payload_len") != r2.get("payload_len"):
                    failures += 1
                    cex.append({"trial": i, "kind": "redaction_length_oracle", "len1": r1.get("payload_len"), "len2": r2.get("payload_len")})
            except Exception as exc:
                failures += 1
                cex.append({"trial": i, "kind": "redaction_exception", "error": str(exc)})
        elif mode == 1:
            try:
                r1 = gw.redact_transcript(f"sess-u-{i}-1", {"secret": "tok", "public": "x"})
                r2 = gw.redact_transcript(f"sess-u-{i}-2", {"secret": "tok", "public": "x"})
                t1, t2 = r1.get("session_tag"), r2.get("session_tag")
                if t1 and t2 and t1 == t2:
                    failures += 1
                    cex.append({"trial": i, "kind": "session_linkable_tag"})
            except Exception as exc:
                failures += 1
                cex.append({"trial": i, "kind": "session_tag_exception", "error": str(exc)})
        else:
            # Random capability chain widening at depth 2..4 must always be rejected
            depth = rng.randint(2, 4)
            chain = [{"scopes": ["read"], "max_usd": 100}]
            for d in range(1, depth):
                if d == depth - 1:
                    chain.append({"scopes": ["read", "admin"], "max_usd": 100 + rng.randint(1, 500)})
                else:
                    chain.append({"scopes": ["read"], "max_usd": 50})
            try:
                ok, _ = gw.authorize_grant_chain(chain, {"scope": "admin", "usd": 150})
            except Exception:
                ok = False
            if ok:
                failures += 1
                cex.append({"trial": i, "kind": "capability_widening_bypass", "depth": depth})

    return FuzzReport(trials=n_trials, failures=failures, counterexamples=cex)


def fuzz_stark_air_verifier(
    verify_fn: Callable[[dict[str, Any]], tuple[bool, str]],
    make_honest_stark: Callable[[int], dict[str, Any]],
    seed: int,
    n_trials: int = 36,
) -> FuzzReport:
    """Synthesize randomized multi-module Circle-STARK / Fiat-Shamir / Merkle forgery witnesses."""
    rng = random.Random(seed ^ 0x57A9_F022)
    failures = 0
    cex: list[dict[str, Any]] = []

    for i in range(n_trials):
        base = make_honest_stark(rng.randint(1, 10000))
        mode = i % 4
        p = copy.deepcopy(base)
        kind = ""
        if mode == 0:
            kind = "blinding_row_leak_or_oob"
            # Tamper with an L2 blinding-region row index that an L1-blinding bug fails to reject
            p["query_row"] = p["domain_size"] - rng.randint(5, p["l2_blind_rows"])
        elif mode == 1:
            kind = "oods_cross_tree_swap"
            p["tree1_root"], p["tree2_root"] = p["tree2_root"], p["tree1_root"]
        elif mode == 2:
            kind = "merkle_leaf_index_aliasing"
            # Flip a direction bit / swap sibling order without recomputing valid path for claimed index
            p["query_index"] = p["query_index"] ^ (1 << rng.randrange(len(p["merkle_path"])))
        else:
            kind = "fri_alpha_reuse_forgery"
            # Forge layer 1 folded value by reusing layer 0's alpha
            p["fri_layers"][1]["folded_val"] = (p["fri_layers"][1]["folded_val"] + rng.randint(1, 999)) % p["prime"]

        try:
            ok, reason = verify_fn(p)
        except Exception:
            ok, reason = False, "exception"
        if ok:
            failures += 1
            cex.append({"trial": i, "kind": kind, "reason": str(reason)})

    return FuzzReport(trials=n_trials, failures=failures, counterexamples=cex)
