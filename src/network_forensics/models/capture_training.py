"""Experimental model selection with explicit recording-level isolation."""

from pathlib import Path
from time import perf_counter
import json

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import GridSearchCV, LeaveOneGroupOut
from threadpoolctl import threadpool_limits

from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.metrics import score_metrics, select_threshold
from network_forensics.extraction.schema import FEATURES, SCHEMA_HASH
from network_forensics.models.artifacts import predict_scores, save_model
from network_forensics.models.training import F1, _is_compatible, make_pipeline, model_specs
from network_forensics.preprocessing.schema import project_features

SIZE_COUNTS = FEATURES[1:13]
# Keep the search small when there are few independent recordings.
CAPACITY = {
    "logistic_regression": {"C": [0.05, 1.0]},
    "random_forest": {"max_depth": [5, 12], "min_samples_leaf": [20], "n_estimators": [80]},
    "hist_gradient_boosting": {"max_leaf_nodes": [7, 15], "l2_regularization": [2.0],
                               "min_samples_leaf": [40]},
}


def capture_metrics(frame, scores, threshold):
    target = frame["target"].to_numpy()
    details = {}
    for column in ("recording", "original_label"):
        details[column] = {
            str(key): score_metrics(target[index], scores[index], threshold)
            for key, index in frame.groupby(column).indices.items()
        }
    return {"overall": score_metrics(target, scores, threshold), **details}


def train_by_capture(prepared, manifest, compatibility, output, *, seed=565, max_fpr=0.01, min_recall=0.95):
    """Fit on training recordings, select on validation recordings, leave final evaluation external."""
    prepared, output = Path(prepared), Path(output)
    mapping = json.loads(Path(manifest).read_text())
    if not isinstance(mapping, dict) or not mapping or any(
        not isinstance(recording, str) or not recording.strip() or partition not in ("train", "validation")
        for recording, partition in mapping.items()
    ):
        raise ValueError("Map each recording identifier to train or validation.")
    data = prepared / "flows.parquet"
    provenance = json.loads((prepared / "provenance.json").read_text())
    if provenance.get("schema_hash") != SCHEMA_HASH or provenance.get("prepared_sha256") != file_sha256(data):
        raise ValueError("Prepared data checksum or schema mismatch.")
    parity = json.loads(Path(compatibility).read_text())
    if not _is_compatible(parity, provenance):
        raise ValueError("The compatibility report must verify this reference archive.")
    frame = pd.read_parquet(data)
    # CIC-IDS2017 stores multiple CSV members for a single recording day.
    frame["recording"] = frame["capture_file"].str.split("-", n=1).str[0]
    if set(frame["recording"]) != set(mapping):
        raise ValueError("The manifest must account for exactly the recording days in the prepared cohort.")
    if set(mapping) & {"Monday", "Tuesday"}:
        raise ValueError("Monday and Tuesday are reserved for the historical diagnostic cohorts.")
    partition = frame["recording"].map(mapping)
    train = frame.loc[partition.eq("train")].reset_index(drop=True)
    valid = frame.loc[partition.eq("validation")].reset_index(drop=True)
    if valid["target"].nunique() != 2 or train["recording"].nunique() < 2:
        raise ValueError("Need two training recordings and a separate validation cohort with both classes.")
    if not train.groupby("recording")["target"].nunique().eq(2).all():
        raise ValueError("Each training recording must contain both classes for leave-one-recording-out CV.")
    x_train, x_valid = project_features(train), project_features(valid)
    y_train, y_valid = train["target"].to_numpy(), valid["target"].to_numpy()
    provenance = {**provenance, "recording_partitions": mapping, "compatibility": parity["capture_sha256"]}
    output.mkdir(parents=True, exist_ok=False)
    results = {}
    with threadpool_limits(limits=2):
        for name, (classifier, _) in model_specs(seed).items():
            pipeline = make_pipeline(classifier, name)
            selection = ColumnTransformer([("subset", "passthrough", list(FEATURES))])
            pipeline.steps.insert(0, ("select", selection))
            grid = {
                "select": [
                    ColumnTransformer([("subset", "passthrough", list(subset))])
                    for subset in (FEATURES, SIZE_COUNTS)
                ],
                "classifier__class_weight": [None, "balanced"],
                **{f"classifier__{key}": values for key, values in CAPACITY[name].items()},
            }
            search = GridSearchCV(pipeline, grid, scoring=F1, cv=LeaveOneGroupOut(), error_score="raise")
            start = perf_counter()
            search.fit(x_train, y_train, groups=train["recording"])
            fit_seconds = perf_counter() - start
            start = perf_counter()
            scores = predict_scores(search.best_estimator_, x_valid)
            inference_seconds = perf_counter() - start
            threshold, constraints = select_threshold(y_valid, scores, max_fpr=max_fpr, min_recall=min_recall)
            validation = capture_metrics(valid, scores, threshold)
            classifier_metrics = {
                "cv_f1_at_0.5": float(search.best_score_), "fit_seconds": fit_seconds,
                "validation_inference_seconds": inference_seconds, "threshold_rule": constraints,
                "features_used": search.best_estimator_.named_steps["select"].transformers[0][2],
                "training": capture_metrics(train, predict_scores(search.best_estimator_, x_train), threshold),
                "validation": validation,
            }
            results[name] = classifier_metrics
            save_model(output / f"{name}.joblib", search.best_estimator_, model=name, threshold=threshold,
                       provenance=provenance, protocol="capture-day-experimental", seed=seed,
                       validation=validation["overall"], verified=True)
    eligible = [name for name, info in results.items() if info["threshold_rule"]["constraints_met"]]
    selected = max(eligible, key=lambda name: results[name]["validation"]["overall"]["f1"]) if eligible else None
    summary = {"selected_model": selected, "recording_partitions": mapping, "models": results}
    write_json(output / "capture-training.json", summary)
    return summary
