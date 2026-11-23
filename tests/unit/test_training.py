import json

import numpy as np
import pandas as pd
import pytest

from network_forensics.data.cicids import save_prepared
from network_forensics.evaluation.metrics import score_metrics, select_threshold
from network_forensics.extraction.schema import SCHEMA_HASH
from network_forensics.models.artifacts import load_model
from network_forensics.models.training import MODEL_NAMES, feature_groups, partitions, train


def test_metrics_orientation_and_one_class():
    result = score_metrics([0, 0, 0, 0, 1, 1], [0.1, 0.2, 0.3, 0.9, 0.2, 0.8], 0.5)
    assert [result[k] for k in ("tn", "fp", "fn", "tp")] == [3, 1, 1, 1]
    assert result["fpr"] == 0.25 and result["fnr"] == 0.5
    one = score_metrics([0, 0], [0.1, 0.2], 0.5)
    assert one["roc_auc"] is None and one["recall"] is None and one["precision"] is None


def test_threshold_constraints_and_infeasibility():
    threshold, rule = select_threshold([0, 0, 1, 1], [0.1, 0.2, 0.3, 0.4])
    assert threshold == 0.3 and rule["constraints_met"]
    _, rule = select_threshold([0, 0, 1, 1], [0.7, 0.8, 0.3, 0.4])
    assert not rule["constraints_met"]


def test_grouped_split_isolation_reproducible(artificial_features):
    x, y = artificial_features
    x, y = pd.concat([x, x], ignore_index=True), np.tile(y, 2)
    exact, near = feature_groups(x)
    tr, te, folds = partitions(y, exact, near, "grouped", 565)
    tr2, te2, _ = partitions(y, exact, near, "grouped", 565)
    assert np.array_equal(tr, tr2) and np.array_equal(te, te2)
    assert len(folds) == 5 and not set(exact[tr]).intersection(exact[te])
    assert all(not set(near[tr][a]).intersection(near[tr][b]) for a, b in folds)


def test_tune_all_models_and_reload(tmp_path, artificial_features):
    x, y = artificial_features
    prepared, results, models = (tmp_path / path for path in ("prepared", "results", "models"))
    save_prepared(x.assign(target=y), {"schema_hash": SCHEMA_HASH}, prepared)
    original = train(prepared, results, models, protocol="standard", budget=1)
    assert original["folds"] == 5
    assert {item["model"] for item in original["protocols"]["standard"]["models"]} == set(MODEL_NAMES)
    assert (results / "standard" / "validation_scores.parquet").is_file()
    assert (results / "standard" / "test_scores.parquet").is_file()
    train_indices = pd.read_csv(results / "standard" / "split.csv")
    assert (train_indices.loc[train_indices.partition == "test", "validation_fold"] == -1).all()
    for name in MODEL_NAMES:
        path = models / "standard" / f"{name}.joblib"
        model, metadata = load_model(path, capture=False)
        assert json.loads(path.with_suffix(".json").read_text()) == metadata
        assert list(model.classes_) == [0, 1]
        with pytest.raises(ValueError, match="verified PCAP compatibility"):
            load_model(path)
