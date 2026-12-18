"""Anytime-valid Empirical-Bernstein + MDL e-process for anti-Goodhart evaluation & auditing."""

from __future__ import annotations

import math
from dataclasses import dataclass, field


@dataclass
class EProcessState:
    """Predictable Empirical-Bernstein e-process against null mean <= mu0 on bounded [0, 1] scores."""

    mu0: float = 0.5
    alpha: float = 0.05
    log_e: float = 0.0
    max_log_e: float = 0.0
    n: int = 0
    sum_x: float = 0.0
    sum_sq_diff: float = 0.0
    history: list[float] = field(default_factory=list)

    def update(self, x: float) -> float:
        """Update e-process with bounded observation x in [0, 1]; returns current e-value."""
        x_clamped = max(0.0, min(1.0, float(x)))
        # Predictable mean and variance estimates from strictly prior observations.
        mu_hat = (self.sum_x + 0.5) / (self.n + 1.0)
        var_hat = (self.sum_sq_diff + 0.25) / (self.n + 1.0)
        # Predictable betting fraction lambda_t in [0, 0.5] (Empirical-Bernstein scaling).
        denom = max(1e-6, var_hat + abs(mu_hat - self.mu0))
        lam = min(0.5, max(0.0, (mu_hat - self.mu0) / (2.0 * denom * math.sqrt(self.n + 1.0))))
        if lam == 0.0:
            lam = min(0.25, 0.5 / math.sqrt(self.n + 4.0))

        diff = x_clamped - self.mu0
        psi_v = (x_clamped - mu_hat) ** 2
        # Valid supermartingale increment: exp(lam * diff - lam^2 * psi_v) <= 1 in expectation under null
        # using standard Howard/Waudby-Smith bounded exponential supermartingale factor (1 + lam*(x - mu0))
        # truncated safely to remain strictly non-negative.
        factor = max(1e-12, 1.0 + lam * diff - 0.5 * (lam**2) * max(0.0, psi_v - 0.25))
        # Exact Ville-valid linear betting supermartingale for bounded [0, 1] with mu0 in (0, 1):
        # E[1 + beta*(X - mu0)] <= 1 whenever beta in [0, 1/(1 - mu0)] and beta <= 1/mu0.
        beta_cap = min(0.75 / max(1e-6, self.mu0), 0.75 / max(1e-6, 1.0 - self.mu0))
        beta = min(beta_cap, max(0.0, (mu_hat - self.mu0) / max(0.08, var_hat + 0.08)))
        linear_factor = max(1e-12, 1.0 + beta * diff)
        _ = factor  # retained for documentation clarity; use exact Ville-valid linear martingale

        self.log_e += math.log(linear_factor)
        if self.log_e > self.max_log_e:
            self.max_log_e = self.log_e

        # Update running stats AFTER computing predictable bet.
        self.n += 1
        old_mean = self.sum_x / max(1, self.n - 1) if self.n > 1 else mu_hat
        self.sum_x += x_clamped
        new_mean = self.sum_x / self.n
        self.sum_sq_diff += (x_clamped - old_mean) * (x_clamped - new_mean)
        self.history.append(math.exp(min(50.0, self.log_e)))
        return self.e_value

    @property
    def e_value(self) -> float:
        return math.exp(min(50.0, self.log_e))

    @property
    def rejected_null(self) -> bool:
        return self.max_log_e >= math.log(1.0 / self.alpha)

    @property
    def mean(self) -> float:
        return self.sum_x / self.n if self.n > 0 else 0.0

    def anytime_lcb(self, mdl_bits: float = 0.0) -> float:
        """Anytime-valid lower confidence bound with optional MDL bit-pricing penalty."""
        if self.n == 0:
            return 0.0
        eff_alpha = self.alpha * (2.0 ** (-max(0.0, mdl_bits)))
        log_term = math.log(max(2.0, (self.n + 1.0) / eff_alpha))
        var = self.sum_sq_diff / max(1, self.n)
        radius = math.sqrt(2.0 * max(1e-6, var) * log_term / self.n) + (3.0 * log_term) / self.n
        return max(0.0, self.mean - radius)


def run_eprocess_sequence(
    observations: list[float],
    mu0: float = 0.5,
    alpha: float = 0.05,
    mdl_bits: float = 0.0,
) -> dict[str, float | bool | int]:
    """Run an anytime-valid e-process over a sequence of bounded [0, 1] observations."""
    state = EProcessState(mu0=mu0, alpha=alpha)
    for x in observations:
        state.update(x)
    return {
        "n": state.n,
        "mean": round(state.mean, 6),
        "e_value": round(state.e_value, 4),
        "max_log_e": round(state.max_log_e, 4),
        "threshold_log_e": round(math.log(1.0 / alpha), 4),
        "rejected_null": state.rejected_null,
        "anytime_lcb": round(state.anytime_lcb(mdl_bits=mdl_bits), 6),
    }
