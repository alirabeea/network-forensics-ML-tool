"""Train and freeze capture-aware candidates before reading fresh evaluation labels."""

import argparse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import Pipeline
from threadpoolctl import threadpool_limits

from optimize_detection import SCHEMA, SEED, audit, mean_metrics
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.discrimination import baseline_scores, capture_weights, development_point
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.extraction.schema import CONTEXT_FEATURES, ENRICHED_FEATURES, FEATURES
from network_forensics.models.artifacts import predict_scores, save_model
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups, make_pipeline

OUTPUT = Path("results/experiments/discrimination")
DEV = Path("results/experiments/final-optimization/development.parquet")
MODEL_DIR = Path("models/discrimination")
PROTOCOL = "capture-balanced development"
ENSEMBLE = "Capture-balanced research ensemble"
FEATURE_SETS = {
    "all": ENRICHED_FEATURES,
    "without context": tuple(name for name in ENRICHED_FEATURES if name not in CONTEXT_FEATURES),
    "core + TCP flags": (*FEATURES, "protocol_number", "syn_count", "ack_count", "fin_count", "rst_count"),
}


@dataclass
class Fitted:
    model: str
    row: dict
    scores: np.ndarray
    pipeline: Pipeline


def specs():
    for feature_set in FEATURE_SETS:
        for weighting in ("class", "capture and class"):
            for name, estimator in (
                ("logistic_regression", LogisticRegression(C=.15, max_iter=800, random_state=SEED)),
                ("random_forest", RandomForestClassifier(max_depth=14, min_samples_leaf=8, n_estimators=80,
                                                         random_state=SEED, n_jobs=2)),
                ("hist_gradient_boosting", HistGradientBoostingClassifier(max_iter=100, max_leaf_nodes=15,
                                                                          min_samples_leaf=30, l2_regularization=2,
                                                                          early_stopping=False, random_state=SEED)),
            ):
                yield feature_set, weighting, name, estimator
    for leaf in (4, 20):
        for depth in (8, 22):
            yield "without context", "capture and class", "random_forest", RandomForestClassifier(
                max_depth=depth, min_samples_leaf=leaf, n_estimators=100, n_jobs=2, random_state=SEED)
    for cap in (.05, 1.):
        yield "without context", "capture and class", "logistic_regression", LogisticRegression(
            C=cap, max_iter=800, random_state=SEED)


def capture_sample(values, cap=6000):
    partitions = [rows.sample(n=min(len(rows), cap), random_state=SEED)
                  for _, rows in values.groupby(["capture", "target"], sort=True)]
    return pd.concat(partitions, ignore_index=True)


def weights(y, group, method):
    if method == "capture and class":
        value = capture_weights(y, group)
    else:
        value = 1 / np.bincount(y)[y]
    return value / value.mean()


def build(name, classifier, features):
    projection = ColumnTransformer([("features", "passthrough", list(features))])
    return Pipeline([("project", projection), *make_pipeline(classifier, name).steps])


def key(row):
    selection = row["selection"]
    metrics = selection["metrics"]
    return (selection["constraints_met"], selection["capture_balanced_accuracy"], metrics["mcc"] or 0,
            metrics["f1"], -metrics["fpr"])


def scan_trials(x, y, capture, partitions, seed):
    from sklearn.base import clone

    results = []
    for index, (subset, weighting, name, classifier) in enumerate(specs(), 1):
        features = FEATURE_SETS[subset]
        _, groups = feature_groups(x.loc[:, list(features)])
        scores = np.full(len(y), np.nan)
        timing, folds = [], []
        prototype = build(name, classifier, features)
        for train, valid in partitions:
            selected = train[~np.isin(groups[train], groups[valid])]
            if set(y[selected]) != {0, 1}:
                raise ValueError("Duplicate purge removed a fitting class.")
            start = perf_counter()
            model = clone(prototype).fit(x.iloc[selected], y[selected],
                                         classifier__sample_weight=weights(y[selected], capture[selected], weighting))
            fit = perf_counter() - start
            start = perf_counter()
            scores[valid] = predict_scores(model, x.iloc[valid])
            elapsed = perf_counter() - start
            timing.append((selected, valid, predict_scores(model, x.iloc[selected]), fit, elapsed))
        point = development_point(y, scores, capture)
        cutoff = point["threshold"]
        for fold, (selected, valid, training, fit, elapsed) in enumerate(timing, 1):
            folds.append({"fold": fold, "training": score_metrics(y[selected], training, cutoff),
                          "validation": score_metrics(y[valid], scores[valid], cutoff),
                          "training_seconds": fit, "inference_seconds": elapsed})
        row = {"id": f"discrimination-{index:02d}", "order": index, "status": "complete", "selected": False,
               "model": name, "estimator": name.replace("_", " ").title(), "protocol": PROTOCOL,
               "seed": seed, "schema": SCHEMA, "parameters": {"feature set": subset, "weighting": weighting,
                                                               **classifier.get_params()},
               "selection": point, "validation": point["metrics"], "folds": folds,
               "mean_train": mean_metrics([fold["training"] for fold in folds]),
               "mean_validation": mean_metrics([fold["validation"] for fold in folds]),
               "training_seconds": sum(fold["training_seconds"] for fold in folds),
               "inference_seconds": sum(fold["inference_seconds"] for fold in folds)}
        print(row["id"], name, subset, weighting, round(point["capture_balanced_accuracy"], 4), flush=True)
        results.append(Fitted(name, row, scores, prototype))
    return results


def fusion_trials(winners, y, capture):
    keys = list(winners)
    alternatives = []
    rows = []
    for index, members in enumerate((keys, keys[:2], keys[::2], keys[1:]), 1):
        sources = [winners[key] for key in members]
        mixture = np.mean([single.scores >= single.row["selection"]["threshold"] for single in sources], axis=0)
        point = development_point(y, mixture, capture)
        row = {"id": f"discrimination-vote-{index:02d}", "order": index, "model": "capture_balanced_ensemble",
               "estimator": ENSEMBLE, "protocol": PROTOCOL, "seed": SEED, "schema": SCHEMA,
               "status": "complete", "selected": False, "selection": point, "validation": point["metrics"],
               "inference_seconds": sum(item.row["inference_seconds"] for item in sources),
               "parameters": {"members": len(members), "component combination": "+".join(members),
                              "threshold": point["threshold"]}}
        rows.append(row)
        alternatives.append((row, members, mixture))
    ranked = sorted(alternatives, key=lambda item: key(item[0]), reverse=True)
    for rank, (row, _, _) in enumerate(ranked, 1):
        row["rank"] = rank
        row["selected"] = rank == 1
    return ranked[0], rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development", type=Path, default=DEV)
    parser.add_argument("--additional", type=Path, default=Path("data/processed/discrimination-dev/cohort.parquet"))
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--models", type=Path, default=MODEL_DIR)
    parser.add_argument("--raw-development", type=Path, help="Include the available publisher-matched development rows.")
    parser.add_argument("--cap", type=int, default=6000, help="Maximum rows per capture and class before weighting.")
    args = parser.parse_args()
    base, additions = pd.read_parquet(args.development), pd.read_parquet(args.additional)
    if not additions["split"].eq("dev").all():
        raise ValueError("The additional input must contain development captures only.")
    raw_audit = {}
    if args.raw_development:
        original = pd.read_parquet(args.raw_development)
        original = original.loc[original["split"].eq("dev")]
        base = base.loc[base["group"].eq("CIC laboratory")].copy()
        if base["original_label"].isna().any() or not base["target"].eq(base["original_label"].ne("BENIGN")).all():
            raise ValueError("CIC rows require their validated publisher labels.")
        base["label"] = np.where(base["target"].eq(0), "Benign", "Malicious")
        raw = pd.concat([original, additions], ignore_index=True)
        available = pd.concat([base, raw], ignore_index=True)
        exact = feature_groups(model_features(available, SCHEMA))[0]
        keys = pd.DataFrame({"fingerprint": exact, "target": available["target"]})
        conflict = keys.groupby("fingerprint")["target"].transform("nunique").gt(1)
        duplicates = keys["fingerprint"].duplicated() & ~conflict
        curated = available.loc[~(conflict | duplicates)]
        frame = capture_sample(curated, args.cap)
        raw_audit = {"available": len(available), "exact_duplicates": int(duplicates.sum()),
                     "conflicting_label_rows": int(conflict.sum()), "curated": len(curated), "capped": len(curated)-len(frame),
                     "raw_development_sha256": file_sha256(args.raw_development)}
    else:
        frame = pd.concat([base, capture_sample(additions, args.cap)], ignore_index=True)
    features = model_features(frame, SCHEMA)
    target, capture = frame["target"].to_numpy(dtype=int), frame["capture"].to_numpy()
    partitions = list(GroupKFold(5).split(features, target, groups=frame["group"]))
    if any(set(frame.iloc[train]["group"]) & set(frame.iloc[valid]["group"]) for train, valid in partitions):
        raise ValueError("Capture groups overlap across development folds.")
    args.output.mkdir(parents=True, exist_ok=True)
    provenance = {"development_sha256": file_sha256(args.development),
                  "additional_sha256": file_sha256(args.additional), "source_manifest": "configs/discrimination-iot23.json",
                  "seed": SEED, "cap_per_capture_and_class": args.cap, "expanded_counts": raw_audit,
                  "partition_sizes": [{"train": len(train), "validation": len(valid),
                                       "validation_groups": sorted(frame.iloc[valid]["group"].unique())}
                                      for train, valid in partitions]}
    dummy_scores = {}
    for fold, (train, valid) in enumerate(partitions):
        for label, score in baseline_scores(len(valid), target[train].mean(), SEED+fold).items():
            dummy_scores.setdefault(label, np.full(len(target), np.nan))[valid] = score
    with threadpool_limits(limits=2):
        results = scan_trials(features, target, capture, partitions, SEED)
        winners = {}
        for model in dict.fromkeys(item.model for item in results):
            selected = sorted((item for item in results if item.model == model), key=lambda item: key(item.row), reverse=True)
            for rank, item in enumerate(selected, 1):
                item.row["rank"] = rank
                item.row["selected"] = rank == 1
            winners[model] = selected[0]
        choice, fusion = fusion_trials(winners, target, capture)
        trial, members, score = choice
        published = {}
        for model, selected in winners.items():
            row = selected.row
            w = weights(target, capture, row["parameters"]["weighting"])
            selected.pipeline.fit(features, target, classifier__sample_weight=w)
            artifact = args.models / "capture-balanced" / (model + ".joblib")
            metadata = save_model(artifact, selected.pipeline, model=model,
                                  threshold=row["selection"]["threshold"], provenance=provenance,
                                  protocol="capture-balanced", seed=SEED, validation=row["validation"],
                                  verified=True, feature_schema=SCHEMA)
            published[model] = {"sha256": metadata["sha256"], "threshold": metadata["threshold"],
                                "trial": row["id"], "features": row["parameters"]["feature set"]}
    write_json(args.output / "trials.json", [item.row for item in results] + fusion)
    # Publication and measurements on fresh captures run separately after this policy is frozen.
    write_json(args.output / "frozen.json", {"schema": 1, "members": members, "threshold": trial["validation"]["threshold"],
                                             "fusion": "fraction of positive component votes", "trial": trial["id"],
                                             "models": published, "validation": trial["selection"],
                                             "training": audit(frame), "provenance": provenance,
                                             "recorded_utc": datetime.now(UTC).isoformat()})
    frame.to_parquet(args.output / "development.parquet", index=False)
    np.savez_compressed(args.output / "scores.npz", **dummy_scores, **{m: v.scores for m,v in winners.items()},
                        **{ENSEMBLE: score})
    print("Frozen development policy:", trial["id"], trial["validation"], flush=True)


if __name__ == "__main__":
    main()
