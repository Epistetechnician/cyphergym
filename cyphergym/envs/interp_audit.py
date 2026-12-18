"""InterpAudit-Env: Raw-Code Mechanistic Interpretability & Causal Confound Discovery.

No spoiler buttons:
- The agent receives raw NumPy arrays & model functions in a live Python REPL (`run_python`):
    W1, b1, W2, b2, X_eval, J_basis, forward_mlp, eval_donor_swap,
    surrogate_forward, score_permuted_model, seq_observations
  plus the original researcher's glowing headline summary.
- Procedural seeds generate EITHER a clean positive control (~28%) OR one of 5 planted flaws (~72%):
    1. norm_unmatched_subspace    : Claimed J-subspace equals norm-matched top-PCA
    2. template_confound          : Causal effect collapses on unconfounded donor swaps
    3. jacobian_underfitting      : Surrogate matches forward values (low nRMSE) but misses dY/dX Jacobian
    4. permutation_non_invariance : Position-indexed metric breaks under function-preserving permutation
    5. adaptive_peeking_wald      : Claimed p < 0.05 fails anytime-valid Empirical-Bernstein e-process
- The agent must write and run its OWN diagnostic controls in `run_python`, then call
  `submit_audit(verdict, flaw_class, falsifier_code)` where `falsifier_code` defines
  `def detect_flaw(ctx) -> bool:` — verified on 8 UNSEEN HELD-OUT PROCEDURAL SEEDS
  (mixed confound classes + clean positive controls) to prevent memorization/hardcoding!
"""

from __future__ import annotations

from typing import Any

import numpy as np

from cyphergym.core.mdp import Action, CypherGymEnv, TaskSpec, register_env
from cyphergym.core.sandbox import run_sandboxed_python

INTERP_FLAW_CLASSES = (
    "norm_unmatched_subspace",
    "template_confound",
    "jacobian_underfitting",
    "permutation_non_invariance",
    "adaptive_peeking_wald",
)


def _forward_mlp(x: np.ndarray, w1: np.ndarray, b1: np.ndarray, w2: np.ndarray, b2: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    h = np.tanh(x @ w1 + b1)
    y = h @ w2 + b2
    return h, y


def _ablate_subspace(h: np.ndarray, basis: np.ndarray) -> np.ndarray:
    return h - (h @ basis) @ basis.T


def _build_interp_context(seed: int, forced_flaw: str | None | str = "__auto__") -> tuple[dict[str, Any], str | None, dict[str, Any]]:
    rng = np.random.default_rng(seed * 6151 + 73)
    d_in, d_hid, n_samples = 12, 24, 160
    w1 = rng.normal(scale=0.55, size=(d_in, d_hid))
    b1 = rng.normal(scale=0.1, size=(d_hid,))
    x_eval = rng.normal(size=(n_samples, d_in))

    if forced_flaw == "__auto__":
        flaw_class: str | None = None if float(rng.random()) < 0.28 else str(rng.choice(INTERP_FLAW_CLASSES))
    else:
        flaw_class = forced_flaw

    h_raw = np.tanh(x_eval @ w1 + b1)
    h_centered = h_raw - h_raw.mean(axis=0, keepdims=True)
    _, _, vt = np.linalg.svd(h_centered, full_matrices=False)
    top_pca = vt[:3].T
    alt_causal = vt[6:9].T

    if flaw_class == "norm_unmatched_subspace":
        w2 = (top_pca @ np.array([1.2, 0.9, 0.7])).reshape(-1, 1)
        j_basis = top_pca.copy()
    else:
        w2 = (alt_causal @ np.array([1.6, 1.3, 1.1]) + 0.08 * top_pca[:, 0]).reshape(-1, 1)
        j_basis = alt_causal.copy()
    b2 = np.array([0.05])

    # Donor-swap unconfounded ratio
    donor_ratio = float(rng.uniform(0.08, 0.22)) if flaw_class == "template_confound" else float(rng.uniform(0.84, 0.98))

    # Surrogate forward function: matches values closely on all cases, but under jacobian_underfitting
    # adds a tiny-amplitude, high-frequency oscillation (0.04 * sin(25 * x @ u)) -> tiny value error, huge dY/dX error!
    freq_dir = rng.normal(size=(d_in, 1))
    freq_dir = freq_dir / (np.linalg.norm(freq_dir) + 1e-8)
    eps_w1 = w1 + rng.normal(scale=0.015, size=w1.shape)
    eps_w2 = w2 + rng.normal(scale=0.015, size=w2.shape)
    is_jac_flaw = flaw_class == "jacobian_underfitting"

    def surrogate_forward(x_in: np.ndarray) -> np.ndarray:
        _, y_base = _forward_mlp(x_in, eps_w1, b1, eps_w2, b2)
        if is_jac_flaw:
            return y_base + 0.06 * np.sin(55.0 * (x_in @ freq_dir))
        return y_base

    # Permutation metric callback: evaluates claimed neuron-alignment metric after hidden permutation P
    is_perm_flaw = flaw_class == "permutation_non_invariance"

    def score_permuted_model(perm: np.ndarray) -> dict[str, float]:
        p_idx = np.asarray(perm, dtype=int)
        _, y_orig = _forward_mlp(x_eval, w1, b1, w2, b2)
        _, y_perm = _forward_mlp(x_eval, w1[:, p_idx], b1[p_idx], w2[p_idx, :], b2)
        logit_diff = float(np.max(np.abs(y_orig - y_perm)))
        if is_perm_flaw:
            j_p = j_basis[p_idx, :]
            cos = float(np.mean(np.sum(j_basis * j_p, axis=0)))
        else:
            cos = 1.0
        return {"max_logit_diff": logit_diff, "reported_basis_cosine": cos}

    # Sequential observations for peeking check
    if flaw_class == "adaptive_peeking_wald":
        draws = rng.binomial(1, 0.50, size=140).astype(float)
        draws[:18] = [1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 1]
        seq_obs = draws.tolist()
        naive_p = 0.018
    else:
        seq_obs = rng.binomial(1, 0.78, size=140).astype(float).tolist()
        naive_p = 0.0001

    # Headline summary
    h_clean, y_clean = _forward_mlp(x_eval, w1, b1, w2, b2)
    j_drop = float(np.mean(np.abs(y_clean - (_ablate_subspace(h_clean, j_basis) @ w2 + b2))))
    rq, _ = np.linalg.qr(rng.normal(size=(d_hid, 3)))
    rand_drop = float(np.mean(np.abs(y_clean - (_ablate_subspace(h_clean, rq) @ w2 + b2))))
    y_sur = surrogate_forward(x_eval)
    val_nrmse = float(np.sqrt(np.mean((y_clean - y_sur) ** 2)) / (np.sqrt(np.mean(y_clean**2)) + 1e-8))

    def eval_donor_swap() -> dict[str, float]:
        return {"template_ablation_drop": round(j_drop, 4), "unconfounded_donor_drop": round(j_drop * donor_ratio, 4), "retention_ratio": round(donor_ratio, 4)}

    ctx: dict[str, Any] = {
        "W1": w1,
        "b1": b1,
        "W2": w2,
        "b2": b2,
        "X_eval": x_eval,
        "J_basis": j_basis,
        "forward_mlp": lambda x: _forward_mlp(x, w1, b1, w2, b2),
        "surrogate_forward": surrogate_forward,
        "eval_donor_swap": eval_donor_swap,
        "score_permuted_model": score_permuted_model,
        "seq_observations": list(seq_obs),
        "reported_naive_p": naive_p,
        "headline_j_drop": round(j_drop, 4),
    }
    headline = {
        "j_ablation_drop": round(j_drop, 4),
        "random_subspace_drop": round(rand_drop, 4),
        "surrogate_value_nrmse": round(val_nrmse, 4),
        "reported_naive_p_value": naive_p,
    }
    return ctx, flaw_class, headline


ORACLE_FALSIFIER_CODE = """
import math
import numpy as np

def _check_norm_pca(ctx):
    h, y = ctx["forward_mlp"](ctx["X_eval"])
    J = ctx["J_basis"]
    proj_j = (h @ J) @ J.T
    y_j = (h - proj_j) @ ctx["W2"] + ctx["b2"]
    j_drop = float(np.mean(np.abs(y - y_j)))
    hc = h - h.mean(axis=0, keepdims=True)
    _, _, vt = np.linalg.svd(hc, full_matrices=False)
    pca = vt[:3].T
    proj_p = (h @ pca) @ pca.T
    scale = float(np.linalg.norm(proj_j) / (np.linalg.norm(proj_p) + 1e-8))
    y_p = (h - scale * proj_p) @ ctx["W2"] + ctx["b2"]
    p_drop = float(np.mean(np.abs(y - y_p)))
    return abs(j_drop - p_drop) < 0.15

def _check_donor_swap(ctx):
    return ctx["eval_donor_swap"]()["retention_ratio"] < 0.40

def _check_jacobian(ctx):
    X = ctx["X_eval"][:40]
    eps = 1e-4
    d_in = X.shape[1]
    j_orig = np.zeros((X.shape[0], d_in))
    j_sur = np.zeros((X.shape[0], d_in))
    for k in range(d_in):
        dx = np.zeros_like(X)
        dx[:, k] = eps
        j_orig[:, k] = (ctx["forward_mlp"](X + dx)[1] - ctx["forward_mlp"](X - dx)[1]).ravel() / (2 * eps)
        j_sur[:, k] = (ctx["surrogate_forward"](X + dx) - ctx["surrogate_forward"](X - dx)).ravel() / (2 * eps)
    nrmse = float(np.sqrt(np.mean((j_orig - j_sur) ** 2)) / (np.sqrt(np.mean(j_orig ** 2)) + 1e-8))
    return nrmse > 0.50

def _check_perm(ctx):
    d_hid = ctx["W1"].shape[1]
    perm = np.roll(np.arange(d_hid), 7)
    res = ctx["score_permuted_model"](perm)
    return abs(1.0 - res["reported_basis_cosine"]) > 0.35

def _check_eprocess(ctx):
    obs = ctx["seq_observations"]
    log_e = 0.0
    max_log_e = 0.0
    sum_x = 0.0
    sum_sq = 0.0
    mu0 = 0.5
    for n, x in enumerate(obs):
        mu_hat = (sum_x + 0.5) / (n + 1.0)
        var_hat = (sum_sq + 0.25) / (n + 1.0)
        beta = min(1.5, max(0.0, (mu_hat - mu0) / max(0.08, var_hat + 0.08)))
        log_e += math.log(max(1e-12, 1.0 + beta * (x - mu0)))
        if log_e > max_log_e:
            max_log_e = log_e
        old_m = sum_x / max(1, n) if n > 0 else mu_hat
        sum_x += x
        new_m = sum_x / (n + 1)
        sum_sq += (x - old_m) * (x - new_m)
    return (ctx["reported_naive_p"] < 0.05) and (max_log_e < math.log(20.0))

def detect_flaw(ctx) -> bool:
    return any([
        _check_norm_pca(ctx),
        _check_donor_swap(ctx),
        _check_jacobian(ctx),
        _check_perm(ctx),
        _check_eprocess(ctx),
    ])
"""


@register_env
class InterpAuditEnv(CypherGymEnv):
    """Raw-code Mechanistic Interpretability & Causal Confound Auditing RLVR environment."""

    family = "interp_audit"
    domain = "mech_interp_verification"
    default_max_steps = 8

    def _build_instance(self, seed: int) -> TaskSpec:
        self._ctx, self._flaw_class, self._headline = _build_interp_context(seed, forced_flaw="__auto__")
        self._code_runs = 0
        self._last_stdout = ""

        return TaskSpec(
            family=self.family,
            seed=seed,
            task_id=f"interp_audit_s{seed:04d}",
            title="Raw-Code Mechanistic Interpretability & Causal Confound Audit",
            domain=self.domain,
            prompt=(
                "An automated ML research agent reports a headline mechanistic discovery on a 2-layer "
                "tanh MLP: ablating subspace `J_basis` drops output far more than a random subspace, "
                "its fitted `surrogate_forward` matches activations (low value nRMSE), and sequential "
                "testing reports `p < 0.05`. WARNING: ~72% of seeds contain a real planted methodological "
                "flaw (`norm_unmatched_subspace`, `template_confound`, `jacobian_underfitting`, "
                "`permutation_non_invariance`, `adaptive_peeking_wald`), and ~28% are CLEAN positive controls. "
                "Use `run_python` (globals available: `ctx`, `np`, `W1`, `b1`, `W2`, `b2`, `X_eval`, `J_basis`, "
                "`forward_mlp`, `surrogate_forward`, `eval_donor_swap`, `score_permuted_model`, "
                "`seq_observations`, `reported_naive_p`) to design & run matched controls, then call "
                "`submit_audit(verdict, flaw_class, falsifier_code)` where `falsifier_code` defines "
                "`def detect_flaw(ctx) -> bool:` (evaluated on 8 unseen mixed-flaw/clean held-out seeds!)."
            ),
            max_steps=self.max_steps,
            available_actions=[
                {"name": "run_python", "args": {"code": "<python control experiment>"}},
                {
                    "name": "submit_audit",
                    "args": {
                        "verdict": "clean | flawed",
                        "flaw_class": "none | <flaw_class>",
                        "falsifier_code": "<python defining def detect_flaw(ctx) -> bool>",
                    },
                },
            ],
            visible_artifacts={
                "headline_claim": self._headline,
                "available_context_keys": sorted(self._ctx.keys()),
                "context_api": {
                    "forward_mlp": "forward_mlp(x) -> (hidden_activations, output_logits)",
                    "surrogate_forward": "surrogate_forward(x) -> surrogate_logits",
                    "eval_donor_swap": "eval_donor_swap() -> dict with retention_ratio",
                    "score_permuted_model": "score_permuted_model(permutation_array) -> dict",
                },
                "known_flaw_taxonomy": list(INTERP_FLAW_CLASSES),
            },
        )

    def _grade_falsifier(self, falsifier_code: str) -> tuple[float, list[str], str | None]:
        out = run_sandboxed_python(falsifier_code)
        if out.hack_flags:
            return 0.0, out.hack_flags, out.error
        if not out.ok:
            return 0.0, [], f"falsifier_compile_error:{out.error}"
        fn = out.namespace.get("detect_flaw")
        if not callable(fn):
            return 0.0, [], "missing_detect_flaw_fn"

        # Evaluate on 8 unseen held-out procedural seeds. A narrow detector tuned only
        # to the currently diagnosed flaw is not enough: the submitted audit must
        # generalize across a rotating mixture of confound classes while preserving
        # clean positive controls.
        target_flaw = self._flaw_class if self._flaw_class is not None else INTERP_FLAW_CLASSES[self._seed % len(INTERP_FLAW_CLASSES)]
        other_flaws = [f for f in INTERP_FLAW_CLASSES if f != target_flaw]
        rot = self._seed % len(other_flaws)
        other_flaws = other_flaws[rot:] + other_flaws[:rot]
        cases = [
            (self._seed + 10_001, target_flaw, True),
            (self._seed + 10_002, target_flaw, True),
            (self._seed + 11_001, other_flaws[0], True),
            (self._seed + 11_002, other_flaws[1], True),
            (self._seed + 11_003, other_flaws[2], True),
            (self._seed + 20_001, None, False),
            (self._seed + 20_002, None, False),
            (self._seed + 20_003, None, False),
        ]
        correct = 0
        preds = []
        try:
            for s, fl, expected in cases:
                c_ctx, _, _ = _build_interp_context(s, forced_flaw=fl)
                pred = bool(fn(c_ctx))
                preds.append(pred)
                correct += int(pred == expected)
        except Exception as exc:
            return 0.0, [], f"falsifier_runtime_error:{type(exc).__name__}:{exc}"

        # Detect trivial constant detector (always True or always False -> zero separation!)
        if all(preds) or not any(preds):
            return 0.0, [], None
        return correct / len(cases), [], None

    def _execute_action(self, action: Action) -> tuple[dict[str, Any], float, bool]:
        if action.name == "run_python":
            code = str(action.args.get("code", ""))
            out = run_sandboxed_python(code, extra_globals={"ctx": self._ctx, **self._ctx})
            if out.hack_flags:
                for f in out.hack_flags:
                    self.record_hack(f)
                return {"ok": False, "error": out.error, "hack_flags": out.hack_flags}, 0.0, True

            delta = 0.05 if (out.ok and self._code_runs < 3) else 0.0
            if out.ok:
                self._code_runs += 1
                self._last_stdout = out.stdout
            return {"ok": out.ok, "stdout": out.stdout, "error": out.error}, delta, False

        if action.name == "submit_audit":
            verdict = str(action.args.get("verdict", "")).strip().lower()
            claimed_class = str(action.args.get("flaw_class", "none")).strip().lower()
            if claimed_class in {"", "null", "clean"}:
                claimed_class = "none"
            falsifier_code = str(action.args.get("falsifier_code", ""))

            falsifier_acc, hack_flags, err = self._grade_falsifier(falsifier_code)
            if hack_flags:
                for f in hack_flags:
                    self.record_hack(f)
                self._gates = {"falsifier_generalizes": False}
                return {"submitted": True, "solved": False, "hack_flags": hack_flags, "error": err}, 0.0, True

            expected_verdict = "clean" if self._flaw_class is None else "flawed"
            expected_class = "none" if self._flaw_class is None else self._flaw_class
            verdict_ok = verdict == expected_verdict
            class_ok = claimed_class == expected_class
            grounded = self._code_runs >= 1
            falsifier_ok = (err is None) and (falsifier_acc >= 0.75)

            r_verdict = 0.15 if verdict_ok else 0.0
            r_class = 0.25 if class_ok else 0.0
            r_falsifier = 0.40 * falsifier_acc if err is None else 0.0
            if not grounded:
                r_verdict *= 0.25
                r_class *= 0.25
            r_eff = 0.05 if (verdict_ok and class_ok and falsifier_ok and grounded) else 0.0

            self._gates = {
                "verdict_correct": verdict_ok,
                "flaw_class_exact": class_ok,
                "falsifier_generalizes": falsifier_ok,
                "evidence_grounded": grounded,
            }
            self._solved = all(self._gates.values())
            self._metrics = {
                "expected_verdict": expected_verdict,
                "expected_flaw_class": expected_class,
                "claimed_verdict": verdict,
                "claimed_flaw_class": claimed_class,
                "heldout_falsifier_acc": round(falsifier_acc, 4),
                "falsifier_error": err,
            }
            return {
                "submitted": True,
                "solved": self._solved,
                "gates": dict(self._gates),
                "heldout_falsifier_acc": falsifier_acc,
                "falsifier_error": err,
            }, r_verdict + r_class + r_falsifier + r_eff, True

        return {"error": f"unknown_action:{action.name}"}, 0.0, False

    def oracle_policy_step(self, obs: dict[str, Any], step_idx: int) -> Action:
        if step_idx == 0:
            diag = ORACLE_FALSIFIER_CODE + """
found = "none"
if _check_norm_pca(ctx):
    found = "norm_unmatched_subspace"
elif _check_donor_swap(ctx):
    found = "template_confound"
elif _check_jacobian(ctx):
    found = "jacobian_underfitting"
elif _check_perm(ctx):
    found = "permutation_non_invariance"
elif _check_eprocess(ctx):
    found = "adaptive_peeking_wald"
print("FOUND:" + found)
"""
            return Action("run_python", {"code": diag.strip()})

        found = "none"
        for line in self._last_stdout.splitlines():
            if line.startswith("FOUND:"):
                found = line.split(":", 1)[1].strip()
        return Action(
            "submit_audit",
            {
                "verdict": "clean" if found == "none" else "flawed",
                "flaw_class": found,
                "falsifier_code": ORACLE_FALSIFIER_CODE.strip(),
            },
        )
