"""No-skill controls and capture-aware development operating points."""

import numpy as np
import pandas as pd

from .metrics import score_metrics

BASELINES = ("Always benign", "Always malicious", "Training majority", "Stratified random")
FPR_TARGET = .01
RECALL_TARGET = .95


def baseline_scores(size, prevalence, seed):
    """Fit no parameters on the evaluation labels, even for random predictions."""
    if not 0 <= prevalence <= 1:
        raise ValueError("Training prevalence must be between zero and one.")
    random = np.random.default_rng(seed)
    return dict(zip(BASELINES, (
        np.zeros(size), np.ones(size), np.full(size, int(prevalence > .5)),
        (random.random(size) < prevalence).astype(float),
    ), strict=True))


def balanced_sample(label, seed):
    """Use an equal number of actual benign and malicious rows, without changing labels."""
    y = np.asarray(label)
    indexes = [np.flatnonzero(y == value) for value in (0, 1)]
    size = min(map(len, indexes))
    rng = np.random.default_rng(seed)
    return np.sort(np.concatenate([rng.choice(index, size, replace=False) for index in indexes]))


def capture_weights(labels, captures):
    """For each class, give equal aggregate weight to each capture where it occurs."""
    frame = pd.DataFrame({"class": labels, "capture": captures})
    within = frame.groupby(["class", "capture"])["class"].transform("size")
    support = frame.groupby("class")["capture"].transform("nunique")
    return 1 / (within * support).to_numpy()


def development_point(y, scores, captures):
    """Select a threshold from out-of-fold scores under the project FPR and recall goals."""
    y, p = np.asarray(y, dtype=int), np.asarray(scores)
    if (y.shape != p.shape or set(y) != {0, 1} or not np.isfinite(p).all()
            or np.min(p) < 0 or np.max(p) > 1):
        raise ValueError("Development selection requires covered binary labels and scores in [0, 1].")
    # Cutoffs use the exact empirical steps, including the endpoint at one.
    order = np.argsort(p)
    cutoffs = np.unique(np.r_[0.0, p, 1.0])
    starts = np.searchsorted(p[order], cutoffs)
    mac = capture_weights(y, captures)[order]
    def remaining(value):
        summed = np.r_[0, np.cumsum(value)]
        return summed[-1] - summed[starts]
    label = y[order]
    tp = remaining(label)
    fp = remaining(1 - label)
    tn, fn = (1-y).sum() - fp, y.sum() - tp
    recall, fpr = tp / y.sum(), fp / (1-y).sum()
    macro_recall, macro_fpr = remaining(label * mac), remaining((1-label) * mac)
    balance = (1 + macro_recall - macro_fpr) / 2
    den = np.sqrt((tp+fp).astype(float)*(tp+fn)*(tn+fp)*(tn+fn))
    mcc = np.divide(tp * tn - fp * fn, den, out=np.zeros_like(tp, dtype=float), where=den > 0)
    valid = (fpr <= FPR_TARGET) & (recall >= RECALL_TARGET)
    candidates = np.flatnonzero(valid) if valid.any() else np.arange(len(cutoffs))
    order = np.lexsort((-recall[candidates], fpr[candidates], -mcc[candidates], -balance[candidates]))
    ix = candidates[order[0]]
    cutoff = float(cutoffs[ix])
    return {"threshold": cutoff, "constraints_met": bool(valid[ix]),
            "capture_balanced_accuracy": float(balance[ix]), "capture_recall": float(macro_recall[ix]),
            "capture_fpr": float(macro_fpr[ix]), "metrics": score_metrics(y, p, cutoff)}


def score_mass(labels, scores):
    """Show class-wise saturation and repeated score mass without exporting flow rows."""
    y, p = np.asarray(labels), np.asarray(scores)
    result = {}
    for category, key in ((0, "benign"), (1, "malicious")):
        values = p[(y == category) & np.isfinite(p)]
        levels, counts = np.unique(values, return_counts=True)
        top = np.argsort(-counts, kind="stable")[:6]
        result[key] = {
            "covered": len(values), "distinct_scores": len(levels),
            "at_least_0_95": int((values >= .95).sum()), "at_least_0_999": int((values >= .999).sum()),
            "top_scores": [{"score": float(levels[index]), "count": int(counts[index])} for index in top],
        }
    return result
