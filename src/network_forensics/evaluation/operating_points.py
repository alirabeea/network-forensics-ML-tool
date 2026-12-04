"""Select operating points on validation predictions and quantify benchmark uncertainty."""

import numpy as np
from sklearn.metrics import roc_curve


def select_profiles(target, scores, *, fpr_cap=0.01, recall_floor=0.995):
    """Return thresholds from labeled validation scores only, using inclusive decisions."""
    y, p = np.asarray(target), np.asarray(scores)
    if set(y) != {0, 1} or not np.isfinite(p).all() or np.any((p < 0) | (p > 1)):
        raise ValueError("Operating point selection requires both classes and finite scores in [0, 1].")
    if not 0 <= fpr_cap <= 1 or not 0 <= recall_floor <= 1:
        raise ValueError("Operating constraints must be in [0, 1].")
    fpr, recall, thresholds = roc_curve(y, p, drop_intermediate=False)
    valid = np.isfinite(thresholds)
    fpr, recall, thresholds = fpr[valid], recall[valid], thresholds[valid]
    positives = np.count_nonzero(y)
    tp, fp = recall * positives, fpr * (len(y) - positives)
    f1 = 2 * tp / (positives + tp + fp)

    def best(mask, priorities):
        candidates = np.flatnonzero(mask)
        if not len(candidates):
            return None
        order = np.lexsort([priority[candidates] for priority in priorities[::-1]])
        return float(thresholds[candidates[order[0]]])

    return {
        "Default 0.5": 0.5,
        "Maximize F1": best(np.ones_like(fpr, dtype=bool), [-f1, fpr, -recall]),
        "Lower false positives": best(fpr <= fpr_cap, [-recall, -f1, fpr]),
        "Higher recall": best(recall >= recall_floor, [fpr, -f1, -recall]),
    }


def calibration(target, scores, bins=10):
    """Brier score and equal-width reliability bins for observed score calibration."""
    y, p = np.asarray(target), np.asarray(scores)
    index = np.minimum((p * bins).astype(int), bins - 1)
    reliability = []
    for j in range(bins):
        mask = index == j
        if mask.any():
            reliability.append({
                "n": int(mask.sum()), "score": float(p[mask].mean()), "observed": float(y[mask].mean()),
            })
    return {
        "brier": float(np.mean((y - p) ** 2)),
        "ece": float(sum(row["n"] * abs(row["score"] - row["observed"]) for row in reliability) / len(y)),
        "bins": reliability,
    }


def cluster_intervals(target, scores, threshold, groups, *, draws=400, seed=565):
    """Percentile intervals resampling rounded feature groups within the same cohort."""
    y, p = np.asarray(target), np.asarray(scores)
    _, inverse = np.unique(groups, return_inverse=True)
    counts = np.zeros((inverse.max() + 1, 4), dtype=np.int64)
    np.add.at(counts, (inverse, 2 * y + (p >= threshold)), 1)
    rng = np.random.default_rng(seed)
    measurements = []
    for _ in range(draws):
        tn, fp, fn, tp = counts[rng.integers(len(counts), size=len(counts))].sum(axis=0)
        measurements.append([
            2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else np.nan,
            fp / (fp + tn) if fp + tn else np.nan,
            tp / (tp + fn) if tp + fn else np.nan,
        ])
    values = np.array(measurements)
    return {
        name: np.quantile(column[np.isfinite(column)], [0.025, 0.975]).tolist() if np.isfinite(column).any() else None
        for name, column in zip(("f1", "fpr", "recall"), values.T)
    }
