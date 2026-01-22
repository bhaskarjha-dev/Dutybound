"""Statistical evaluators: pass@1, pass^5, cluster bootstrap, Wilson CIs, Fairlearn."""

from __future__ import annotations

import math
from typing import Any

import numpy as np
from fairlearn.metrics import MetricFrame
from statsmodels.stats.proportion import proportion_confint


def compute_pass_at_1_and_pass_pow_k(
    trial_results_by_task: dict[str, list[bool]],
    *,
    k: int = 5,
) -> tuple[float, float]:
    """Compute mean pass@1 and pass^k across tasks."""
    if not trial_results_by_task:
        return 0.0, 0.0
    p1_vals: list[float] = []
    pk_vals: list[float] = []
    for outcomes in trial_results_by_task.values():
        n = len(outcomes)
        c = sum(1 for ok in outcomes if ok)
        p1_vals.append(c / n if n > 0 else 0.0)
        if n < k:
            pk_vals.append(1.0 if c == n and n > 0 else 0.0)
        else:
            num = math.comb(c, k)
            den = math.comb(n, k)
            pk_vals.append(num / den if den > 0 else 0.0)
    return float(np.mean(p1_vals)), float(np.mean(pk_vals))


def cluster_bootstrap_ci(
    task_scores: list[tuple[str, float]],
    *,
    resamples: int = 10_000,
    seed: int = 42,
) -> tuple[float, float, float]:
    """Compute mean and 95% cluster bootstrap confidence interval."""
    if not task_scores:
        return 0.0, 0.0, 0.0
    clusters: dict[str, list[float]] = {}
    for cid, val in task_scores:
        clusters.setdefault(cid, []).append(val)
    cluster_keys = sorted(clusters.keys())
    cluster_arrays = [clusters[k] for k in cluster_keys]
    point = float(np.mean([v for _, v in task_scores]))
    if len(cluster_arrays) <= 1:
        return point, point, point

    rng = np.random.default_rng(seed)
    n_clusters = len(cluster_arrays)
    means = np.empty(resamples, dtype=np.float64)
    for idx in range(resamples):
        picked = rng.integers(0, n_clusters, size=n_clusters)
        vals: list[float] = []
        for p in picked:
            vals.extend(cluster_arrays[int(p)])
        means[idx] = float(np.mean(vals))
    lo, hi = np.percentile(means, [2.5, 97.5])
    return round(point, 4), round(float(lo), 4), round(float(hi), 4)


def wilson_ci(successes: int, total: int, alpha: float = 0.05) -> tuple[float, float, float]:
    """Compute proportion and 95% Wilson score confidence interval."""
    if total <= 0:
        return 0.0, 0.0, 0.0
    rate = successes / total
    lo, hi = proportion_confint(successes, total, alpha=alpha, method="wilson")
    return round(rate, 4), round(float(lo), 4), round(float(hi), 4)


def compute_metric_frame_slices(
    records: list[dict[str, Any]],
) -> dict[str, dict[str, dict[str, float]]]:
    """Compute Fairlearn MetricFrame pass-rate and INR-cost slices across 4 required dimensions."""
    if not records:
        return {}
    y_true = np.ones(len(records), dtype=int)
    y_pred = np.array([1 if r["passed"] else 0 for r in records], dtype=int)
    costs = np.array([float(r.get("cost_inr", 0.0)) for r in records], dtype=float)

    def _accuracy(yt: Any, yp: Any) -> float:
        return float(np.mean(np.asarray(yt) == np.asarray(yp)))

    def _mean_cost(_yt: Any, idx_vals: Any) -> float:
        return float(np.mean(idx_vals))

    dims = ("entity_type", "regulator", "circular_length", "language")
    out: dict[str, dict[str, dict[str, float]]] = {}
    for dim in dims:
        sf = [str(r.get(dim, "unknown")) for r in records]
        mf_acc = MetricFrame(metrics=_accuracy, y_true=y_true, y_pred=y_pred, sensitive_features=sf)
        mf_cost = MetricFrame(
            metrics=_mean_cost, y_true=y_true, y_pred=costs, sensitive_features=sf
        )
        acc_map: dict[Any, Any] = mf_acc.by_group.to_dict()
        cost_map: dict[Any, Any] = mf_cost.by_group.to_dict()
        dim_map: dict[str, dict[str, float]] = {}
        for group_name, acc_val in acc_map.items():
            cost_val = cost_map[group_name]
            dim_map[str(group_name)] = {
                "pass_rate": round(float(acc_val), 4),
                "mean_cost_inr": round(float(cost_val), 6),
                "n": float(sum(1 for g in sf if g == str(group_name))),
            }
        out[dim] = dim_map
    return out
