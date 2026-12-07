"""Compare frozen ensemble families using nested capture-group out-of-fold predictions."""

import argparse
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from threadpoolctl import threadpool_limits

from augment_raw_ml import validated_rows
from network_forensics.data.cicids import write_json
from network_forensics.evaluation.metrics import score_metrics, select_threshold
from network_forensics.inference.ensemble import COMPONENTS, SCHEMA, score_logit, score_policy
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups
from train_raw_ml import build_classifier, development_sample, fingerprint, fit_anomaly, singleton, summarize

RELEASE = Path("models/release")
BASES = ("lr", "forest", "boost")
CANDIDATES = (
    "hard_vote", "weighted_vote", "calibrated_soft_vote", "stack", "stack_with_anomaly",
    "specialist_stack", "specialist_stack_with_anomaly",
)


def development(source, raw):
    table = pd.read_parquet(source / "cohort.parquet")
    _, dev = development_sample(table)
    wed, _ = validated_rows(raw / "Wednesday-ml-prefix.pcapng", raw / "GeneratedLabelledFlows.zip", "Wednesday")
    combined = pd.concat([dev, wed], ignore_index=True)
    return table, combined


def grouped_splits(table):
    return list(GroupKFold(n_splits=min(5, table["group"].nunique())).split(table, groups=table["group"]))


def predict_components(dev, train, test, features, duplicates, metadata):
    predictions = {}
    packet = singleton(dev).to_numpy()
    labels = dev["target"].to_numpy()
    cic = dev["group"].str.startswith("CIC-IDS2017").to_numpy()
    for key, (_, meta) in metadata.items():
        schema = meta.get("feature_schema", "legacy")
        ref = features[schema]
        fit_rows = train if key == "forest" else train[~cic[train]]
        score_rows = test[packet[test]] if key == "packet" else test
        if key == "packet":
            fit_rows = fit_rows[packet[fit_rows]]
        if key == "anomaly":
            fit_rows = fit_rows[labels[fit_rows] == 0]
        vector_ids = duplicates[schema]
        fit_rows = fit_rows[~np.isin(vector_ids[fit_rows], vector_ids[score_rows])]
        values = np.full(len(dev), np.nan)
        if len(score_rows) and len(fit_rows):
            if key == "anomaly":
                pipeline = fit_anomaly(ref.iloc[fit_rows])
                values[score_rows] = pipeline.score_samples(ref.iloc[score_rows])
            elif np.unique(labels[fit_rows]).size == 2:
                pipeline = build_classifier(meta["model"], meta["hyperparameters"]).fit(ref.iloc[fit_rows], labels[fit_rows])
                values[score_rows] = predict_scores(pipeline, ref.iloc[score_rows])
        predictions[key] = values
    return predictions


def stack_branch(inputs, scores, target, subset, scope):
    enough = subset & np.isfinite(np.column_stack([scores[key] for key in inputs])).all(axis=1)
    if np.unique(target[enough]).size < 2:
        raise ValueError("Stacking branch has insufficient labeled development scores.")
    values = np.column_stack([scores[key][enough] for key in inputs])
    fit = LogisticRegression(C=1.0, max_iter=500).fit(score_logit(values), target[enough])
    return {"scope": scope, "method": "linear", "inputs": list(inputs),
            "coefficients": fit.coef_[0].tolist(), "intercept": float(fit.intercept_[0])}


def learn(name, scores, target, packets, thresholds):
    subset = np.ones(len(target), dtype=bool)
    if name in {"hard_vote", "weighted_vote", "calibrated_soft_vote"}:
        weights = (np.ones(len(BASES)) if name != "weighted_vote" else np.asarray([
            score_metrics(target[np.isfinite(scores[key])], scores[key][np.isfinite(scores[key])], thresholds[key])["f1"] or 0
            for key in BASES
        ]))
        parameters = [[thresholds[key]] for key in BASES]
        method = "vote"
        if name == "calibrated_soft_vote":
            method, parameters = "calibrated", []
            for key in BASES:
                valid = np.isfinite(scores[key])
                fit = LogisticRegression(max_iter=500).fit(score_logit(scores[key][valid, None]), target[valid])
                parameters.append([float(fit.coef_[0, 0]), float(fit.intercept_[0])])
        return [{"scope": "all", "method": method, "inputs": list(BASES), "weights": (weights / weights.sum()).tolist(),
                 "parameters": parameters}]
    inputs = (*BASES, "anomaly") if name.endswith("with_anomaly") else BASES
    if name.startswith("specialist"):
        return [stack_branch((*inputs, "packet"), scores, target, packets, "singleton"),
                stack_branch(inputs, scores, target, ~packets, "multi")]
    return [stack_branch(inputs, scores, target, subset, "all")]


def generate_policy(dev, metadata):
    target, packets = dev["target"].to_numpy(), singleton(dev).to_numpy()
    thresholds = {key: entry["threshold"] for key, (_, entry) in metadata.items()}
    schemas = {entry.get("feature_schema", "legacy") for _, entry in metadata.values()}
    features = {schema: model_features(dev, schema) for schema in schemas}
    duplicates = {schema: feature_groups(frame)[1] for schema, frame in features.items()}
    outer_candidates = {name: np.full(len(dev), np.nan) for name in CANDIDATES}
    outer_bases = {name: np.full(len(dev), np.nan) for name in metadata}
    started = perf_counter()
    for number, (training, evaluation) in enumerate(grouped_splits(dev), 1):
        inner = {name: np.full(len(dev), np.nan) for name in metadata}
        for train, val in grouped_splits(dev.iloc[training]):
            validation_rows = training[val]
            block = predict_components(dev, training[train], validation_rows, features, duplicates, metadata)
            for key, scores in block.items():
                inner[key][validation_rows] = scores[validation_rows]
        predicted = predict_components(dev, training, evaluation, features, duplicates, metadata)
        for key, scores in predicted.items():
            outer_bases[key][evaluation] = scores[evaluation]
        for name, aggregate in outer_candidates.items():
            try:
                branches = learn(name, {key: value[training] for key, value in inner.items()},
                                 target[training], packets[training], thresholds)
            except ValueError:
                continue
            aggregate[evaluation] = score_policy({"branches": branches}, predicted, packets)[evaluation]
        print(f"Outer validation fold {number} complete", flush=True)
    comparisons = {}
    fitted = {}
    for name, output in outer_candidates.items():
        if not np.isfinite(output).all():
            comparisons[name] = {"abstained": int(np.isnan(output).sum()), "eligible": False}
            continue
        threshold, constraint = select_threshold(target, output)
        fitted[name] = {"branches": learn(name, outer_bases, target, packets, thresholds), "threshold": threshold}
        comparisons[name] = {"eligible": True, "constraint": constraint, "validation": summarize(dev, output, threshold)}
    individual = {}
    for key, scores in outer_bases.items():
        valid = np.isfinite(scores)
        individual[key] = summarize(dev.loc[valid], scores[valid], thresholds[key])
    def rank(name):
        result = comparisons[name]
        metrics = result["validation"]["metrics"]
        return result["constraint"]["constraints_met"], metrics["f1"], -metrics["fpr"]

    # Candidates are ordered for a deterministic tie-break in favor of simpler scoring.
    winner = max(fitted, key=rank)
    manifest = {
        "schema": SCHEMA, "name": winner, **fitted[winner],
        "artifacts": {key: entry["sha256"] for key, (_, entry) in metadata.items()},
        "validation": comparisons[winner]["validation"]["metrics"],
    }
    summary = {"candidates": comparisons, "individual_validation": individual, "selected": winner,
               "development_rows": len(dev), "groups": sorted(dev["group"].unique()), "validation_seconds": perf_counter() - started}
    print(winner, manifest["validation"], flush=True)
    return manifest, summary, fitted


def evaluate(table, metadata, policy, candidates):
    if table.empty:
        return {"rows": 0, "models": {}, "ensembles": {}}
    packets = singleton(table).to_numpy()
    observations = {}
    scores = {}
    for key, (pipeline, entry) in metadata.items():
        valid = packets if key == "packet" else np.ones(len(table), dtype=bool)
        features = model_features(table.loc[valid], entry.get("feature_schema", "legacy"))
        started = perf_counter()
        predicted = pipeline.score_samples(features) if key == "anomaly" else predict_scores(pipeline, features)
        elapsed = perf_counter() - started
        grouped = np.full(len(table), np.nan)
        grouped[valid] = predicted
        scores[key] = grouped
        observations[key] = {**summarize(table.loc[valid], predicted, entry["threshold"]), "inference_seconds": elapsed}
    comparisons = {}
    for name, candidate in candidates.items():
        started = perf_counter()
        predictions = score_policy(candidate, scores, packets)
        elapsed = perf_counter() - started
        comparisons[name] = {**summarize(table, predictions, candidate["threshold"]), "fusion_seconds": elapsed,
                             "abstained": int(np.isnan(predictions).sum())}
    for key in ("logistic_regression", "random_forest", "hist_gradient_boosting"):
        model, meta = load_model(RELEASE / "grouped" / (key + ".joblib"))
        started = perf_counter()
        predicted = predict_scores(model, model_features(table, "legacy"))
        elapsed = perf_counter() - started
        observations["grouped/" + key] = {**summarize(table, predicted, meta["threshold"]), "inference_seconds": elapsed}
    return {"rows": len(table), "models": observations, "ensembles": comparisons, "selected": policy["name"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cohort", type=Path, default=Path("data/processed/raw-ml"))
    parser.add_argument("--raw", type=Path, default=Path("data/raw"))
    parser.add_argument("--independent", type=Path)
    parser.add_argument("--reuse-selection", action="store_true", help="Replay the already frozen policy without fitting.")
    parser.add_argument("--output", type=Path, default=Path("results/experiments/ensemble"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    metadata = {key: load_model(RELEASE / (path + ".joblib")) for key, path in COMPONENTS.items()}
    with threadpool_limits(limits=2):
        table, dev = development(args.cohort, args.raw)
        if args.reuse_selection:
            manifest, report, candidates = (json.loads((args.output / name).read_text()) for name in
                                            ("ensemble.json", "selection.json", "candidates.json"))
            if manifest["artifacts"] != {key: entry["sha256"] for key, (_, entry) in metadata.items()}:
                raise ValueError("Model hashes differ from the frozen experiment.")
        else:
            manifest, report, candidates = generate_policy(dev, metadata)
            write_json(args.output / "ensemble.json", manifest)
            write_json(args.output / "selection.json", report)
            write_json(args.output / "candidates.json", candidates)
        if args.independent:
            fresh = pd.read_parquet(args.independent)
            overlap = np.isin(fingerprint(fresh), fingerprint(dev))
            report["independent"] = evaluate(fresh.loc[~overlap], metadata, manifest, candidates)
            report["independent"]["feature_overlap_removed"] = int(overlap.sum())
            report["independent"]["sources"] = json.loads(args.independent.with_name("sources.json").read_text())
        test = table.loc[table["split"].eq("test")]
        report["historical"] = evaluate(test.loc[~np.isin(fingerprint(test), fingerprint(dev))], metadata, manifest, candidates)
    write_json(args.output / "evidence.json", report)


if __name__ == "__main__":
    main()
