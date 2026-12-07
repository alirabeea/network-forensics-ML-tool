"""Versioned, privacy-preserving metrics, curves and search history for the dashboard."""

import json
from pathlib import Path
import re

import numpy as np
from sklearn.metrics import precision_recall_curve, roc_curve

from .metrics import score_metrics
from .operating_points import calibration

SCHEMA = 1
PROFILE_NAMES = ("Balanced", "High Sensitivity", "Low False Positives")


def curves(target, scores, thresholds, *, calibrate=False):
    mask = np.isfinite(scores)
    y, scores = np.asarray(target)[mask], np.asarray(scores)[mask]
    if not len(y):
        return {}
    result = {}
    if np.unique(y).size == 2:
        precision, recall, _ = precision_recall_curve(y, scores)
        fpr, tpr, _ = roc_curve(y, scores)
        for name, x, z in (("pr", recall, precision), ("roc", fpr, tpr)):
            indexes = np.rint(np.linspace(0, len(x)-1, min(len(x), 120))).astype(int)
            result[name] = {"x": x[indexes].tolist(), "y": z[indexes].tolist()}
    bins = np.linspace(0, 1, 21)
    result["histogram"] = {"bins": bins.tolist(),
                           "benign": np.histogram(scores[y == 0], bins=bins)[0].tolist(),
                           "malicious": np.histogram(scores[y == 1], bins=bins)[0].tolist()}
    if calibrate:
        result["reliability"] = calibration(y, scores)
    candidates = np.unique(np.r_[np.linspace(0, 1, 101), thresholds])
    # A suffix count gives exact confusion counts at every displayed threshold.
    order = np.argsort(scores)
    sorted_scores = scores[order]
    malicious = np.r_[0, np.cumsum(y[order])]
    starts = np.searchsorted(sorted_scores, candidates)
    tp, npred = malicious[-1] - malicious[starts], len(y) - starts
    fp = npred - tp
    fn, tn = malicious[-1] - tp, (len(y) - malicious[-1]) - fp
    def ratio(top, bottom):
        return float(top / bottom) if bottom else None
    result["thresholds"] = [
        {"threshold": float(cutoff), "tp": int(a), "fp": int(b), "tn": int(c), "fn": int(d),
         "precision": ratio(a, a+b), "recall": ratio(a, a+d), "f1": ratio(2*a, 2*a+b+d),
         "fpr": ratio(b, b+c), "fnr": ratio(d, a+d)}
        for cutoff, a, b, c, d in zip(candidates, tp, fp, tn, fn, strict=True)
    ]
    return result


def normalized_matrix(metrics, percent=False):
    matrix = [[metrics["tn"], metrics["fp"]], [metrics["fn"], metrics["tp"]]]
    return [[100 * value / sum(row) if sum(row) else None for value in row] for row in matrix] if percent else matrix


def pareto_front(rows, x="fpr", y="recall", *, maximize_x=False):
    """Return non-dominated trial IDs, preserving ties and maximizing the Y metric."""
    groups = {}
    for row in rows:
        cost, benefit = trial_metric(row, x), trial_metric(row, y)
        if cost is not None and benefit is not None:
            groups.setdefault(cost, []).append((row["id"], benefit))
    frontier = set()
    best = -np.inf
    for cost in sorted(groups, reverse=maximize_x):
        group = groups[cost]
        top = max(benefit for _, benefit in group)
        if top > best:
            frontier.update(key for key, benefit in group if benefit == top)
            best = top
    return frontier


def trial_metric(trial, key):
    if key == "training_f1":
        return trial.get("mean_train", {}).get("f1", {}).get("mean")
    if key.endswith("_seconds"):
        return trial.get(key)
    return trial.get("validation", {}).get(key)


def category(value):
    return json.dumps(value, allow_nan=False) if value is None or isinstance(value, (dict, list, bool)) else str(value)


def trial_heatmap(trials, x, y, metric):
    visits = {}
    xs = list(dict.fromkeys(category(row["parameters"][x]) for row in trials if x in row["parameters"]))
    ys = list(dict.fromkeys(category(row["parameters"][y]) for row in trials if y in row["parameters"]))
    for trial in trials:
        params = trial["parameters"]
        value = trial_metric(trial, metric)
        if x in params and y in params and value is not None:
            visits.setdefault((category(params[x]), category(params[y])), []).append(value)
    cells = []
    for y_value in ys:
        for x_value in xs:
            hit = visits.get((x_value, y_value), [])
            cells.append({"x": x_value, "y": y_value, "mean": float(np.mean(hit)) if hit else None,
                          "median": float(np.median(hit)) if hit else None,
                          "count": len(hit), "std": float(np.std(hit)) if hit else None,
                          "min": min(hit) if hit else None, "max": max(hit) if hit else None})
    return xs, ys, cells


def validate(data, trials):
    if data.get("schema") != SCHEMA or trials.get("schema") != SCHEMA or data["experiment"] != trials["experiment"]:
        raise ValueError("Incompatible performance and trial versions.")
    if data["default_cohort"] not in data["cohorts"] or data["recommended"] not in data["models"]:
        raise ValueError("Unknown recommended model or evaluation cohort.")
    if not re.fullmatch(r"[0-9a-f]{64}", data["policy_sha256"]):
        raise ValueError("Invalid policy identifier.")
    if data["models"][data["recommended"]]["artifact"] != data["policy_sha256"]:
        raise ValueError("The evaluation does not identify the recommended artifact.")
    for cohort in data["cohorts"].values():
        n = cohort["rows"]
        classes = cohort["classes"]
        if (type(n) is not int or n < 0 or set(classes) - {"0", "1"}
                or any(type(count) is not int or count < 0 for count in classes.values()) or sum(classes.values()) != n):
            raise ValueError("Invalid cohort class counts.")
        for name, model in cohort["results"].items():
            if name not in data["models"] or "Balanced" not in model["profiles"]:
                raise ValueError("Unrecognized evaluated model or operating point.")
            for entry in model["profiles"].values():
                counts = [entry[key] for key in ("tn", "fp", "fn", "tp")]
                if (any(type(count) is not int or count < 0 for count in counts)
                        or sum(counts) != entry["n"] or entry["n"] > n or entry["abstained"] != n - entry["n"]
                        or sum(counts[:2]) > classes.get("0", 0) or sum(counts[2:]) > classes.get("1", 0)):
                    raise ValueError("Confusion counts or abstentions do not reconcile.")
    ids, selected = set(), set()
    for row in trials["trials"]:
        ids.add(row["id"])
        if row["status"] not in {"complete", "failed", "incomplete"} or not isinstance(row["parameters"], dict):
            raise ValueError("Invalid optimization trial record.")
        if row["selected"]:
            key = row["model"], row["protocol"]
            if key in selected or row["status"] != "complete" or row["rank"] != 1:
                raise ValueError("Invalid selected trial or rank.")
            selected.add(key)
    if len(ids) != len(trials["trials"]):
        raise ValueError("Duplicate optimization trial IDs.")
    return data, trials


def load_evaluation(folder):
    try:
        path = Path(folder)
        return validate(json.loads((path / "FINAL_EVALUATION.json").read_text()),
                        json.loads((path / "FINAL_TRIALS.json").read_text()))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        raise ValueError(f"Evaluation artifacts unavailable: {error}") from error
