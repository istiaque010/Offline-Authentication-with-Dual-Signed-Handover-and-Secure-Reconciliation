"""Paired inference on matched case IDs.

Resampling unit = case (each case is an independent order with its own workload draw);
bootstrap is stratified by workload seed. p-values from exact McNemar tests on paired
binary outcomes; Holm adjustment across the pre-registered comparisons.
"""
from __future__ import annotations

import numpy as np
from scipy.stats import binomtest


def paired_bootstrap_samples(a: np.ndarray, b: np.ndarray, strata: np.ndarray, B: int, seed: int = 0) -> np.ndarray:
    """Stratified bootstrap distribution of mean(a) - mean(b) for paired outcomes (0/1)."""
    rng = np.random.default_rng(seed)
    d = np.asarray(a, float) - np.asarray(b, float)
    idx_by = [np.flatnonzero(strata == s) for s in np.unique(strata)]
    stats = np.empty(B)
    for i in range(B):
        sel = np.concatenate([rng.choice(ix, size=len(ix), replace=True) for ix in idx_by])
        stats[i] = d[sel].mean()
    return stats


def paired_bootstrap_diff(a: np.ndarray, b: np.ndarray, strata: np.ndarray, B: int, seed: int = 0):
    """CI for mean(a) - mean(b) where a[i], b[i] are paired outcomes (0/1)."""
    stats = paired_bootstrap_samples(a, b, strata, B, seed)
    d = np.asarray(a, float) - np.asarray(b, float)
    return float(d.mean()), float(np.quantile(stats, 0.025)), float(np.quantile(stats, 0.975))


def noninferiority_p(stats: np.ndarray, margin: float) -> float:
    """One-sided bootstrap p for H0: diff >= margin (rejecting it shows diff < margin)."""
    return float(((stats >= margin).sum() + 1) / (len(stats) + 1))


def mcnemar_exact(a: np.ndarray, b: np.ndarray) -> tuple[int, int, float]:
    a, b = np.asarray(a, bool), np.asarray(b, bool)
    n10, n01 = int((a & ~b).sum()), int((~a & b).sum())
    n = n10 + n01
    p = 1.0 if n == 0 else binomtest(n10, n, 0.5, alternative="two-sided").pvalue
    return n10, n01, float(p)


def holm(pvals: list[float]) -> list[float]:
    m = len(pvals)
    order = np.argsort(pvals)
    adj = np.empty(m)
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, (m - rank) * pvals[i])
        adj[i] = min(1.0, run)
    return adj.tolist()
