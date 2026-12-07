"""Binary metrics with malicious as the positive class."""

import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score, roc_curve


def ratio(a, b):
    return float(a / b) if b else None


def score_metrics(y, scores, threshold):
    y, scores = np.asarray(y), np.asarray(scores)
    if y.ndim != 1 or scores.shape != y.shape or not np.isin(y, [0, 1]).all():
        raise ValueError("Expected aligned one-dimensional scores and binary labels.")
    covered = np.isfinite(scores)
    total = len(y)
    y, scores = y[covered], scores[covered]
    tn, fp, fn, tp = confusion_matrix(y, scores >= threshold, labels=[0, 1]).ravel() if len(y) else (0, 0, 0, 0)
    two_classes = np.unique(y).size == 2
    recall, specificity = ratio(tp, tp + fn), ratio(tn, tn + fp)
    mcc_denominator = np.sqrt(float(tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {
        "threshold": float(threshold), "n": int(len(y)),
        "total": total, "abstained": total - len(y), "coverage": ratio(len(y), total),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "accuracy": ratio(tp + tn, len(y)), "precision": ratio(tp, tp + fp),
        "recall": recall, "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "f2": ratio(5 * tp, 5 * tp + fp + 4 * fn),
        "fpr": ratio(fp, fp + tn), "fnr": ratio(fn, fn + tp),
        "specificity": specificity, "balanced_accuracy": (recall + specificity) / 2 if two_classes else None,
        "mcc": (ratio(float(tp) * tn - float(fp) * fn, mcc_denominator)
                if mcc_denominator else 0.0 if two_classes else None),
        "average_precision": float(average_precision_score(y, scores)) if two_classes else None,
        "roc_auc": float(roc_auc_score(y, scores)) if two_classes else None,
    }


def select_threshold(y, scores, *, max_fpr=0.01, min_recall=0.95):
    y, scores = np.asarray(y), np.asarray(scores)
    if np.unique(y).size != 2 or not 0 <= max_fpr <= 1 or not 0 <= min_recall <= 1:
        raise ValueError("Threshold selection needs both classes and constraints between 0 and 1.")
    fpr, recall, thresholds = roc_curve(y, scores, drop_intermediate=False)
    positives = np.count_nonzero(y == 1)
    tp, fp = recall * positives, fpr * (len(y) - positives)
    f1 = 2 * tp / (positives + tp + fp)
    finite = np.isfinite(thresholds)
    feasible = finite & (fpr <= max_fpr) & (recall >= min_recall)
    eligible = np.flatnonzero(feasible if feasible.any() else finite)
    ranked = np.lexsort((np.abs(thresholds[eligible] - 0.5), -recall[eligible], fpr[eligible], -f1[eligible]))
    index = eligible[ranked[0]]
    return float(thresholds[index]), {
        "max_fpr": max_fpr, "min_recall": min_recall, "constraints_met": bool(feasible.any()),
        "candidates": int(finite.sum()), "feasible_candidates": int(feasible.sum()),
    }
