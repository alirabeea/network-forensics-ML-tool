"""Numerical, provenance and UI regression tests for the evaluation dashboard."""

from copy import deepcopy
import json
from pathlib import Path

import numpy as np
import pytest
from sklearn.metrics import (
    accuracy_score, balanced_accuracy_score, confusion_matrix, f1_score, fbeta_score, matthews_corrcoef,
    precision_recall_curve, precision_score, recall_score, roc_curve,
)

from network_forensics.evaluation.metrics import score_metrics
from network_forensics.evaluation.performance import (
    curves, load_evaluation, normalized_matrix, pareto_front, trial_heatmap, validate,
)
from network_forensics.inference.ensemble import load_policy, policy_components, required_components, score_policy

ROOT = Path(__file__).resolve().parents[2]


def test_binary_metrics_match_sklearn_on_covered_scores():
    y = np.array([1, 0, 1, 0, 1, 0, 0, 0, 1, 1])
    scores = np.array([0.88, 0.1, 0.5, 0.52, 0.2, 0.3, np.nan, np.inf, .9, .99])
    available = np.isfinite(scores)
    target, decisions = y[available], scores[available] >= 0.5
    result = score_metrics(y, scores, 0.5)
    assert normalized_matrix(result) == confusion_matrix(target, decisions, labels=[0, 1]).tolist() == [[2, 1], [1, 4]]
    assert result["accuracy"] == accuracy_score(target, decisions)
    assert result["precision"] == precision_score(target, decisions)
    assert result["recall"] == recall_score(target, decisions)
    assert result["f1"] == pytest.approx(f1_score(target, decisions))
    assert result["f2"] == pytest.approx(fbeta_score(target, decisions, beta=2))
    assert result["balanced_accuracy"] == balanced_accuracy_score(target, decisions)
    assert result["mcc"] == pytest.approx(matthews_corrcoef(target, decisions))
    assert result["fpr"] == pytest.approx(1/3)
    assert result["fnr"] == pytest.approx(1/5)
    assert result["abstained"] == 2 and result["coverage"] == pytest.approx(0.8)


def test_undefined_metrics_and_zero_row_normalization():
    result = score_metrics([0, 0, 0], [0.2, 0.3, np.nan], 0.5)
    assert normalized_matrix(result, percent=True) == [[100, 0], [None, None]]
    for key in ("precision", "recall", "f1", "fnr", "average_precision", "roc_auc", "mcc"):
        assert result[key] is None
    empty = score_metrics([1], [np.nan], .5)
    assert empty["coverage"] == 0 and empty["accuracy"] is None and empty["tn"] == 0
    with pytest.raises(ValueError, match="aligned"):
        score_metrics([0, 1], [.2], .5)


def test_curves_and_inclusive_operating_threshold():
    y = np.array([1, 0, 0, 1, 0, 1])
    scores = np.array([.81, .32, .15, .55, .48, .22])
    data = curves(y, scores, [.55], calibrate=True)
    precision, recall, _ = precision_recall_curve(y, scores)
    fpr, tpr, _ = roc_curve(y, scores)
    assert data["pr"] == {"x": recall.tolist(), "y": precision.tolist()}
    assert data["roc"] == {"x": fpr.tolist(), "y": tpr.tolist()}
    row = next(value for value in data["thresholds"] if value["threshold"] == .55)
    result = score_metrics(y, scores, .55)
    assert all(value == result[key] for key, value in row.items())
    assert sum(row["n"] for row in data["reliability"]["bins"]) == len(y)
    assert "pr" not in curves([1, 1], [.8, .3], [.5])


def trial(name, x, y, fpr, recall):
    return {"id": name, "parameters": {"x": x, "y": y}, "validation": {"fpr": fpr, "recall": recall}}


def test_pareto_frontier_keeps_ties_and_heatmap_keeps_unsampled_cells_blank():
    rows = [trial("first", 1, None, .01, .8), trial("tied", 1, None, .01, .8),
            trial("dominated", 1, None, .03, .7), trial("high_recall", 2, True, .03, .91),
            trial("dominated_tie", 2, True, .05, .91)]
    assert pareto_front(rows) == {"first", "tied", "high_recall"}
    xs, ys, cells = trial_heatmap(rows, "x", "y", "recall")
    assert xs == ["1", "2"] and ys == ["null", "true"]
    assert cells[0]["std"] == pytest.approx(np.std([.8, .8, .7]))
    assert cells[0]["mean"] == pytest.approx(np.mean([.8, .8, .7]))
    assert cells[0]["count"] == 3 and cells[3]["count"] == 2 and cells[3]["std"] == 0
    assert all(cells[i]["count"] == 0 and cells[i]["mean"] is None for i in (1, 2))


def test_published_evaluation_and_trial_ranks_are_valid(tmp_path):
    data, trials = load_evaluation(ROOT / "reports/paper")
    cohort = data["cohorts"][data["default_cohort"]]
    assert data["recommended"] in cohort["results"]
    assert all(row["id"] and row["parameters"] for row in trials["trials"])
    corrupt = deepcopy(data)
    corrupt["cohorts"][data["default_cohort"]]["results"][data["recommended"]]["profiles"]["Balanced"]["fp"] += 1
    with pytest.raises(ValueError, match="reconcile"):
        validate(corrupt, trials)
    corrupt = deepcopy(data)
    corrupt["models"][data["recommended"]]["artifact"] = "0"*64
    with pytest.raises(ValueError, match="recommended artifact"):
        validate(corrupt, trials)
    with pytest.raises(ValueError, match="unavailable"):
        load_evaluation(tmp_path)
    (tmp_path / "FINAL_EVALUATION.json").write_text(json.dumps(data))
    (tmp_path / "FINAL_TRIALS.json").write_text("{invalid")
    with pytest.raises(ValueError, match="unavailable"):
        load_evaluation(tmp_path)


def test_policy_profiles_pinned_paths_and_missing_evidence(tmp_path):
    directory = ROOT / "models/release"
    policy = load_policy(directory, filename="ensemble-optimized.json")
    assert all(path.startswith("optimized") for path in policy_components(policy).values())
    required = required_components(policy)
    assert required <= policy_components(policy).keys()
    assert {"Balanced", "High Sensitivity", "Low False Positives"} == set(policy["profiles"])
    inputs = {name: np.array([1.0, np.nan, 0.0]) for name in required}
    result = score_policy(policy, inputs, [False, False, True])
    assert result[0] == pytest.approx(1) and np.isnan(result[1]) and result[2] == 0
    policy["components"][next(iter(required))] = "../untrusted/pipeline"
    (tmp_path / "ensemble.json").write_text(json.dumps(policy))
    with pytest.raises(ValueError, match="bundle paths"):
        load_policy(tmp_path)


def test_trivial_baselines_reconcile_and_show_why_f1_is_misleading():
    from network_forensics.evaluation.baselines import add_baselines, balanced_f1

    cohort = {"rows": 100, "classes": {"0": 2, "1": 98},
              "results": {"reference": {"by_capture": {"mixed": {"benign": 2, "malicious": 98}}}}}
    add_baselines({"models": {}, "cohorts": {"mixed": cohort}})
    malicious = cohort["results"]["Always malicious"]["profiles"]["Balanced"]
    assert malicious == cohort["results"]["Cohort majority"]["profiles"]["Balanced"]
    assert (malicious["tp"], malicious["fp"], malicious["tn"], malicious["fn"]) == (98, 2, 0, 0)
    assert malicious["f1"] > .98
    assert malicious["balanced_accuracy"] == .5 and malicious["mcc"] == 0
    assert balanced_f1(malicious) == pytest.approx(2 / 3)
    random = cohort["results"]["Stratified random (seed 565)"]
    assert random["profiles"]["Balanced"] == {
        key: random["by_capture"]["mixed"][key] for key in random["profiles"]["Balanced"]
    }


def test_pareto_supports_maximizing_specificity_and_negative_mcc():
    rows = [
        {"id": "a", "inference_seconds": 2, "validation": {"mcc": -.2, "specificity": .5, "recall": .2}},
        {"id": "b", "inference_seconds": 1, "validation": {"mcc": -.1, "specificity": .7, "recall": .2}},
        {"id": "c", "inference_seconds": 3, "validation": {"mcc": .4, "specificity": .4, "recall": .8}},
    ]
    assert pareto_front(rows, "inference_seconds", "mcc") == {"b", "c"}
    assert pareto_front(rows, "specificity", "recall", maximize_x=True) == {"b", "c"}
