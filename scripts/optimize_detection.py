"""Fit reproducible grouped searches, freeze decisions, then evaluate labeled captures."""

import argparse
from collections import Counter
from datetime import UTC, datetime
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_curve, roc_curve
from sklearn.model_selection import GroupKFold, ParameterSampler, StratifiedKFold, train_test_split
from threadpoolctl import threadpool_limits

from augment_raw_ml import validated_rows
from train_raw_ml import development_sample, fingerprint, make_pipeline, packet_counts, singleton
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.evaluation.operating_points import calibration
from network_forensics.inference.ensemble import COMPONENTS, load_policy, score_policy
from network_forensics.models.anomaly import BenignIsolationForest
from network_forensics.models.artifacts import load_model, predict_scores, save_model
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups

SEED = 565
SCHEMA = "raw-pcap-v2"
RELEASE = Path("models/release")
PROFILE_NAMES = ("Balanced", "High Sensitivity", "Low False Positives")
METRICS = ("accuracy", "precision", "recall", "f1", "fpr", "fnr", "average_precision")
FAMILIES = {
    "lr": ("logistic_regression", LogisticRegression),
    "forest": ("random_forest", RandomForestClassifier),
    "boost": ("hist_gradient_boosting", HistGradientBoostingClassifier),
    "packet": ("hist_gradient_boosting", HistGradientBoostingClassifier),
    "anomaly": ("isolation_forest", BenignIsolationForest),
}
SPACES = {
    "lr": [
        {"C": [.01, .1, 1, 10], "solver": ["lbfgs"], "l1_ratio": [0], "class_weight": [None, "balanced"], "max_iter": [500]},
        {"C": [.1, 1, 10], "solver": ["saga"], "l1_ratio": [0.25, .75, 1], "class_weight": [None, "balanced"], "max_iter": [1200]},
    ],
    "forest": {"n_estimators": [60, 100, 160], "max_depth": [6, 10, 18], "min_samples_split": [2, 8],
               "min_samples_leaf": [2, 8], "max_features": ["sqrt", .5], "bootstrap": [True, False],
               "class_weight": [None, "balanced"]},
    "boost": {"learning_rate": [.035, .075, .15], "max_iter": [80, 140], "max_leaf_nodes": [12, 24, 36],
              "min_samples_leaf": [10, 25, 60], "max_depth": [None, 6], "l2_regularization": [0, 1, 5],
              "early_stopping": [False], "class_weight": [None, "balanced"]},
    "anomaly": {"n_estimators": [60, 100, 160], "max_samples": [128, 256, 512],
                "max_features": [.55, .8, 1.0], "contamination": ["auto"]},
}
SPACES["packet"] = SPACES["boost"]
BUDGET = {"lr": 12, "forest": 14, "boost": 12, "packet": 8, "anomaly": 8}


def operating_profiles(target, scores):
    valid = np.isfinite(scores)
    labels, observations = np.asarray(target)[valid], np.asarray(scores)[valid]
    if np.unique(labels).size < 2:
        raise ValueError("Threshold selection requires both classes among covered records.")
    fpr, recall, stops = roc_curve(labels, observations, drop_intermediate=False)
    fpr, recall, stops = (item[1:] for item in (fpr, recall, stops))
    positives, negatives = labels.sum(), len(labels) - labels.sum()
    tp, fp = recall * positives, fpr * negatives
    f1 = 2 * tp / (positives + tp + fp)
    precision = np.divide(tp, tp + fp, out=np.zeros_like(tp), where=tp + fp > 0)
    policies = {
        "Balanced": ((fpr <= .01) & (recall >= .95) & (precision >= .95), (-f1, -recall, fpr),
                     "Maximize F1 within 1% FPR, 95% recall and 95% precision when feasible.",
                     (-f1, -recall, fpr)),
        "High Sensitivity": (fpr <= .05, (-recall, -f1, fpr),
                             "Maximize recall under a 5% development FPR ceiling.", (fpr, -recall, -f1)),
        "Low False Positives": ((fpr <= .01) & (recall >= .80), (fpr, -f1, -recall),
                                "Minimize FPR while retaining at least 80% recall and staying under 1% FPR.",
                                (-f1, fpr, -recall)),
    }
    result = {}
    for name, (eligible, order, rationale, fallback) in policies.items():
        candidates = np.flatnonzero(eligible)
        met = bool(len(candidates))
        if not met:
            candidates = np.arange(len(stops))
            order = fallback
        index = candidates[np.lexsort(tuple(value[candidates] for value in reversed(order)))[0]]
        cutoff = float(stops[index])
        result[name] = {"threshold": cutoff, "constraint_met": met, "rationale": rationale,
                        "validation": score_metrics(target, scores, cutoff)}
    return result


def estimator(key, params):
    label, klass = FAMILIES[key]
    options = {"random_state": SEED}
    if key in {"forest", "anomaly"}:
        options["n_jobs"] = 2
    return make_pipeline(klass(**(options | params)), label)


def fixed_params(key, old):
    params = dict(old["hyperparameters"])
    if key == "lr":
        params.pop("penalty", None)
        params["l1_ratio"] = 0
    return params


def rank_search(trial):
    scores = trial["validation"]
    return (trial["constraint_met"], scores["f1"], scores["recall"], -scores["fpr"], scores["precision"] or 0)


def fit_model(pipeline, values, y, key):
    if key == "anomaly":
        pipeline.fit(values.iloc[np.flatnonzero(y == 0)])
    else:
        pipeline.fit(values, y)
    return pipeline


def run_scores(pipeline, values, key):
    if not len(values):
        return np.array([], dtype=float)
    return pipeline.score_samples(values) if key == "anomaly" else predict_scores(pipeline, values)


def mean_metrics(rows):
    result = {}
    for metric in METRICS:
        samples = [row[metric] for row in rows if row[metric] is not None]
        result[metric] = {"mean": float(np.mean(samples)) if samples else None,
                          "std": float(np.std(samples)) if samples else None}
    return result


def trial_search(frame, splits, key, old, *, protocol, budget):
    selected = singleton(frame).to_numpy() if key == "packet" else np.ones(len(frame), dtype=bool)
    schema = "singleton-packet" if key == "packet" else SCHEMA
    x, y = model_features(frame, schema), frame["target"].to_numpy()
    keys = feature_groups(x)[1]
    prepared = []
    for train, valid in splits:
        train, valid = train[selected[train]], valid[selected[valid]]
        if protocol == "grouped":
            train = train[~np.isin(keys[train], keys[valid])]
        prepared.append((train, valid))
    search_space = SPACES[key]
    pool = [fixed_params(key, old), *ParameterSampler(search_space, n_iter=budget-1, random_state=SEED)]
    trials, ranked = [], []
    for number, params in enumerate(pool, 1):
        started = perf_counter()
        record = {"id": f"{protocol}-{key}-{number:02d}", "order": number, "model": key, "parameters": params,
                  "protocol": protocol, "schema": schema, "seed": SEED, "selected": False, "status": "complete"}
        out = np.full(len(frame), np.nan)
        raw_folds = []
        try:
            for fold, (train, valid) in enumerate(prepared, 1):
                if not len(valid):
                    continue
                if np.unique(y[train]).size != 2:
                    raise ValueError(f"Fold {fold} lacks both training classes after duplicate purging.")
                start = perf_counter()
                pipeline = fit_model(estimator(key, params), x.iloc[train], y[train], key)
                fit_time = perf_counter() - start
                start = perf_counter()
                v = run_scores(pipeline, x.iloc[valid], key)
                elapsed = perf_counter() - start
                if not np.isfinite(v).all():
                    raise ValueError(f"Fold {fold} emitted nonfinite scores.")
                out[valid] = v
                training = run_scores(pipeline, x.iloc[train], key)
                raw_folds.append((fold, train, valid, training, v, fit_time, elapsed))
            profiles = operating_profiles(y[selected], out[selected])
            balanced = profiles["Balanced"]
            cutoff = balanced["threshold"]
            folds = [{"fold": fold, "training": score_metrics(y[train], tr, cutoff),
                      "validation": score_metrics(y[valid], va, cutoff), "training_seconds": fit_time,
                      "inference_seconds": elapsed, "validation_groups": sorted(frame.iloc[valid]["group"].unique())}
                     for fold, train, valid, tr, va, fit_time, elapsed in raw_folds]
            record.update(validation=balanced["validation"], constraint_met=balanced["constraint_met"], folds=folds,
                          mean_train=mean_metrics([row["training"] for row in folds]),
                          mean_validation=mean_metrics([row["validation"] for row in folds]),
                          training_seconds=sum(row["training_seconds"] for row in folds),
                          inference_seconds=sum(row["inference_seconds"] for row in folds))
            ranked.append((record, out, profiles))
        except (ValueError, FloatingPointError) as error:
            record.update(status="failed", reason=str(error), folds=[
                {"fold": fold, "training": score_metrics(y[train], tr, .5),
                 "validation": score_metrics(y[valid], va, .5), "training_seconds": fit_time,
                 "inference_seconds": elapsed, "validation_groups": sorted(frame.iloc[valid]["group"].unique())}
                for fold, train, valid, tr, va, fit_time, elapsed in raw_folds
            ])
        record["elapsed_seconds"] = perf_counter() - started
        trials.append(record)
    if not ranked:
        return trials, None
    ranked.sort(key=lambda entry: rank_search(entry[0]), reverse=True)
    for rank, (row, _, _) in enumerate(ranked, 1):
        row["rank"] = rank
    winner, scores, profiles = ranked[0]
    winner["selected"] = True
    start = perf_counter()
    model = fit_model(estimator(key, winner["parameters"]), x.iloc[np.flatnonzero(selected)], y[selected], key)
    winner["refit_seconds"] = perf_counter() - start
    print(protocol, key, winner["id"], winner["validation"]["f1"], flush=True)
    return trials, (model, winner, scores, profiles)


def make_candidates(scores, results, y, packets):
    base = ["lr", "forest", "boost"]
    params = {key: results[key][3]["Balanced"]["threshold"] for key in base + ["packet"] if results.get(key)}
    weights = {key: results[key][1]["validation"]["f1"] for key in params}

    def branch(keys, weighted=False, scope="all"):
        strength = np.array([weights.get(key, 0.) if weighted else 1. for key in keys])
        return {"scope": scope, "method": "vote", "inputs": keys, "weights": (strength / strength.sum()).tolist(),
                "parameters": [[params[key]] for key in keys]}

    methods = {"equal_vote": [branch(base)], "weighted_vote": [branch(base, True)],
               "logistic_forest_vote": [branch(["lr", "forest"])],
               "forest_boost_vote": [branch(["forest", "boost"])]}
    if "packet" in params:
        methods["singleton_vote"] = [branch(["lr", "forest", "packet"], True, "singleton"),
                                     branch(base, True, "multi")]
    trials, candidates = [], {}
    for index, (name, branches) in enumerate(methods.items(), 1):
        values = score_policy({"branches": branches}, scores, packets)
        item = {"id": f"grouped-ensemble-{index:02d}", "order": index, "model": "ensemble", "protocol": "grouped",
                "schema": SCHEMA, "seed": SEED, "selected": False, "status": "complete"}
        profile = operating_profiles(y, values)
        balanced = profile["Balanced"]
        item.update(parameters={"strategy": name, "threshold": balanced["threshold"], "members": len(branches[0]["inputs"]),
                                "singleton_route": len(branches) > 1}, validation=balanced["validation"],
                    constraint_met=balanced["constraint_met"], branches=branches)
        if balanced["validation"]["coverage"] != 1:
            item.update(status="incomplete", reason="At least one grouped fold lacks complete coverage.")
        else:
            candidates[name] = {"branches": branches, "threshold": balanced["threshold"], "profiles": profile}
        trials.append(item)
    eligible = sorted((row for row in trials if row["status"] == "complete"), key=rank_search, reverse=True)
    for rank, row in enumerate(eligible, 1):
        row["rank"] = rank
    choice = eligible[0]
    choice["selected"] = True
    return choice["parameters"]["strategy"], candidates, trials


def audit(frame):
    return {"rows": len(frame), "classes": frame["target"].value_counts().sort_index().to_dict(),
            "duplicates": int(pd.Series(fingerprint(frame)).duplicated().sum()),
            "groups": frame.groupby("group")["target"].agg(["size", "sum"]).reset_index().to_dict("records"),
            "families": frame.loc[frame["target"].eq(1), "detail"].value_counts().to_dict(),
            "protocol": pd.crosstab(frame["protocol"], frame["target"]).to_dict(),
            "packet_sizes": {name: frame.loc[mask, "target"].value_counts().to_dict() for name, mask in
                             (("Singleton", singleton(frame)), ("2 to 4", packet_counts(frame).between(2, 4)),
                              ("5 or more", packet_counts(frame).ge(5)))},
            "feature_coverage": model_features(frame, SCHEMA).notna().mean().to_dict()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results/experiments/final-optimization"))
    parser.add_argument("--models", type=Path, default=Path("models/optimization"))
    parser.add_argument("--cohort", type=Path, default=Path("data/processed/raw-ml/cohort.parquet"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    all_rows = pd.read_parquet(args.cohort)
    _, original = development_sample(all_rows)
    cic = []
    for day in ("Wednesday", "Thursday"):
        sample, details = validated_rows(Path(f"data/raw/{day}-ml-prefix.pcapng"),
                                         Path("data/raw/GeneratedLabelledFlows.zip"), day)
        sample["group"] = "CIC laboratory"
        cic.append(sample)
        print(day, details, flush=True)
    frame = pd.concat([original, *cic], ignore_index=True)
    grouped = list(GroupKFold(5).split(frame, groups=frame["group"]))
    old = {key: load_model(RELEASE / (name + ".joblib"))[1] for key, name in COMPONENTS.items()}
    records, results = [], {}
    with threadpool_limits(limits=2):
        for key in FAMILIES:
            rows, result = trial_search(frame, grouped, key, old[key], protocol="grouped", budget=BUDGET[key])
            records.extend(rows)
            results[key] = result
            write_json(args.output / "trials.json", records)
        outputs = {key: item[2] for key, item in results.items() if item}
        winner, candidates, fusion_trials = make_candidates(outputs, results, frame["target"].to_numpy(), singleton(frame))
        records.extend(fusion_trials)
        provenance = {"data": "IoT-23v2 development and strict CIC Wednesday/Thursday pairs",
                      "cohort_sha256": file_sha256(args.cohort), "source_manifest": "configs/raw-ml-iot23.json",
                      "cic_manifest": "configs/raw-ml-cic-prefixes.json", "protocol": "capture-group",
                      "seed": SEED, "rows": len(frame), "groups": sorted(frame["group"].unique())}
        model_meta = {}
        for key, item in results.items():
            if not item:
                continue
            fitted, trial, _, profiles = item
            protocol = "optimized-packet" if key == "packet" else "optimized-anomaly" if key == "anomaly" else "optimized"
            model_name = FAMILIES[key][0]
            metadata = save_model(args.models / protocol / f"{model_name}.joblib", fitted, model=model_name,
                                  threshold=profiles["Balanced"]["threshold"], provenance=provenance, protocol=protocol,
                                  seed=SEED, validation=trial["validation"], verified=True, feature_schema=trial["schema"],
                                  score_kind="anomaly" if key == "anomaly" else "supervised")
            model_meta[key] = {"path": f"{protocol}/{model_name}", "sha256": metadata["sha256"],
                               "schema": trial["schema"], "profiles": profiles, "refit_seconds": trial["refit_seconds"]}
        policy = {"schema": 1, "name": winner, **candidates[winner],
                  "components": {key: info["path"] for key, info in model_meta.items()},
                  "artifacts": {key: info["sha256"] for key, info in model_meta.items()},
                  "validation": candidates[winner]["profiles"]["Balanced"]["validation"]}
        write_json(args.output / "ensemble.json", policy)
        write_json(args.output / "candidates.json", candidates)
        write_json(args.output / "models.json", model_meta)
        frame.to_parquet(args.output / "development.parquet", index=False)
        np.savez_compressed(args.output / "grouped-scores.npz", **outputs)
        write_json(args.output / "development.json", {"audit": audit(frame), "provenance": provenance,
                   "recorded_utc": datetime.now(UTC).isoformat(), "scikit_learn": sklearn.__version__})
        print("FROZEN:", winner, policy["validation"], flush=True)
        fitting, holdout = train_test_split(frame, test_size=.2, random_state=SEED, stratify=frame["target"])
        fitting, holdout = fitting.reset_index(drop=True), holdout.reset_index(drop=True)
        conventional = {}
        conventional_splits = list(StratifiedKFold(5, shuffle=True, random_state=SEED).split(fitting, fitting["target"]))
        for key in ("lr", "forest", "boost"):
            rows, result = trial_search(fitting, conventional_splits, key, old[key], protocol="stratified", budget=5)
            records.extend(rows)
            model, winner, _, profiles = result
            scores = run_scores(model, model_features(holdout, SCHEMA), key)
            conventional[key] = {"scores": scores, "profiles": profiles, "trial": winner["id"]}
        write_json(args.output / "trials.json", records)
        write_json(args.output / "standard-profiles.json", {key: info["profiles"] for key, info in conventional.items()})
        holdout.to_parquet(args.output / "standard-reference.parquet", index=False)
        np.savez_compressed(args.output / "standard-scores.npz", **{key: info["scores"] for key, info in conventional.items()})
        write_json(args.output / "standard-metadata.json", {"training": len(fitting),
                   "rounded_overlap": int(np.isin(fingerprint(holdout), fingerprint(fitting)).sum())})


if __name__ == "__main__":
    main()
