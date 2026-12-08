"""Fit three classifiers on the expanded CIC archive and run nested size experiments."""

import argparse
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from threadpoolctl import threadpool_limits

from evaluate_optimization import evaluation_reference, read
from prepare_expanded_cic import OUTPUT as PREPARED
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.discrimination import development_point
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.extraction.schema import FEATURES
from network_forensics.models.artifacts import predict_scores, save_model
from network_forensics.models.training import feature_groups, make_pipeline

SEED = 565
OUTPUT = Path("results/experiments/cic-expanded")
MODELS = Path("models/cic-expanded")
SIZES = (10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000)
TRIAL_ROWS = 120_000
NAMES = ("logistic_regression", "random_forest", "hist_gradient_boosting")


def prototypes(model):
    if model == NAMES[0]:
        return [LogisticRegression(C=c, class_weight=w, max_iter=250, random_state=SEED)
                for c, w in ((.1, None), (.1, "balanced"), (1, "balanced"))]
    if model == NAMES[1]:
        return [RandomForestClassifier(n_estimators=trees, max_depth=depth, min_samples_leaf=leaf, class_weight=w,
                                       n_jobs=4, random_state=SEED)
                for trees, depth, leaf, w in ((40, 12, 4, "balanced"), (50, 16, 6, None), (40, 18, 10, "balanced"))]
    return [HistGradientBoostingClassifier(max_iter=iterations, max_leaf_nodes=leaves, learning_rate=rate,
                                           class_weight=w, early_stopping=False, max_bins=127, random_state=SEED)
            for iterations, leaves, rate, w in ((100, 15, .1, None), (130, 31, .075, "balanced"),
                                                (100, 15, .15, "balanced"), (120, 31, .1, None))]


def stratified_order(frame):
    generator = np.random.default_rng(SEED)
    priorities = np.empty(len(frame))
    for group in frame.groupby(["day", "target"]).indices.values():
        indices = generator.permutation(group)
        priorities[indices] = (np.arange(len(group)) + generator.random(len(group))) / len(group)
    return np.argsort(priorities)


def dataset_partition(frame):
    # A seeded 64-bit hash bucket keeps each rounded vector in one partition.
    rng = np.random.default_rng(SEED)
    mask = (frame["near"].to_numpy(dtype="uint64") ^ rng.integers(0, np.iinfo("uint64").max, dtype="uint64")) % 5 == 0
    return frame.loc[~mask].reset_index(drop=True), frame.loc[mask].reset_index(drop=True)


def matched_diagnostic_vectors(base):
    observed = []
    for name in ("Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
        capture = base / name
        matched, provenance = evaluation_reference(capture, name.split("-")[0])
        observed.append(feature_groups(matched.loc[:, FEATURES])[1])
        print("Reserved diagnostic near-vectors:", name, provenance["matched_rows"], flush=True)
    return np.unique(np.concatenate(observed))


def choose(model, sample):
    from sklearn.base import clone

    x = sample.loc[:, FEATURES]
    y = sample["target"].to_numpy(dtype=int)
    groups = sample["day"].to_numpy()
    near = sample["near"].to_numpy()
    folds = list(GroupKFold(5).split(x, y, groups))
    trials = []
    for index, estimator in enumerate(prototypes(model), 1):
        scores = np.full(len(sample), np.nan)
        fit_info = []
        for train, valid in folds:
            fit = train[~np.isin(near[train], near[valid])]
            if set(y[fit]) != {0, 1}:
                raise ValueError("The captured training days do not provide both classes.")
            before = perf_counter()
            fitted = make_pipeline(clone(estimator), model).fit(x.iloc[fit], y[fit])
            seconds = perf_counter() - before
            start = perf_counter()
            scores[valid] = predict_scores(fitted, x.iloc[valid])
            fit_info.append({"fit_rows": len(fit), "fit_malicious": int(y[fit].sum()),
                             "validation_rows": len(valid), "validation_malicious": int(y[valid].sum()),
                             "training_seconds": seconds, "inference_seconds": perf_counter()-start,
                             "day": str(groups[valid][0]), "purged": len(train)-len(fit)})
        selection = development_point(y, scores, sample["capture_file"].to_numpy())
        for info, (_, valid) in zip(fit_info, folds, strict=True):
            info["metrics"] = score_metrics(y[valid], scores[valid], selection["threshold"])
        trials.append({"id": f"expanded-{model}-{index:02d}", "model": model, "parameters": estimator.get_params(),
                       "selection": selection, "folds": fit_info, "seconds": sum(item["training_seconds"] for item in fit_info)})
        print(trials[-1]["id"], round(selection["capture_balanced_accuracy"], 5), flush=True)
    def rank(item):
        point = item[1]["selection"]
        return point["constraints_met"], point["capture_balanced_accuracy"], point["metrics"]["mcc"] or 0, point["metrics"]["f1"]
    selected, winning = max(enumerate(trials), key=rank)
    for item in trials:
        item["selected"] = item is winning
    return prototypes(model)[selected], winning, trials


def run(args):
    summary = read(args.prepared / "expanded.json")
    frame = pd.read_parquet(args.prepared / "unique.parquet")
    diagnostic = matched_diagnostic_vectors(Path("data/raw"))
    overlap = frame["near"].isin(diagnostic)
    eligible = frame.loc[~overlap].reset_index(drop=True)
    training, test = dataset_partition(eligible)
    del frame, eligible
    order = stratified_order(training)
    tuning = training.iloc[order[:TRIAL_ROWS]].reset_index(drop=True)
    args.output.mkdir(parents=True, exist_ok=True)
    test.to_parquet(args.output / "test.parquet", index=False)
    meta = {"seed": SEED, "archive_sha256": summary["archive_sha256"], "prepared_sha256": summary["sha256"],
            "training": len(training), "test": len(test), "tuning": len(tuning),
            "training_classes": training["target"].value_counts().to_dict(), "test_classes": test["target"].value_counts().to_dict(),
            "excluded_diagnostic_near_rows": int(overlap.sum()), "outer_partition": "seeded hash buckets of rounded features",
            "inner_partition": "five held recording days on fitting rows, with cross-day rounded purging"}
    models, trials, points = {}, [], []
    x_test, y_test = test.loc[:, FEATURES], test["target"].to_numpy(dtype=int)
    with threadpool_limits(limits=4):
        for model in NAMES:
            estim, winner, history = choose(model, tuning)
            trials.extend(history)
            write_json(args.output / "trials.json", trials)
            threshold = winner["selection"]["threshold"]
            sizes = [size for size in SIZES if size < len(training)] if model == NAMES[-1] else []
            for size in [*sizes, len(training)]:
                subset = training if size == len(training) else training.iloc[order[:size]]
                features = subset.loc[:, FEATURES]
                y = subset["target"].to_numpy(dtype=int)
                start = perf_counter()
                from sklearn.base import clone
                pipeline = make_pipeline(clone(estim), model).fit(features, y)
                fit_seconds = perf_counter() - start
                begin = perf_counter()
                scores = predict_scores(pipeline, x_test)
                elapsed = perf_counter() - begin
                metrics = score_metrics(y_test, scores, threshold)
                info = {"model": model, "training_rows": len(y), "benign": int((y==0).sum()), "malicious": int(y.sum()),
                        "training_seconds": fit_seconds, "inference_seconds": elapsed, "metrics": metrics,
                        "study": "Fixed CIC 80/20 diagnostic", "trial": winner["id"]}
                points.append(info)
                print("Size", model, size, "BA", metrics["balanced_accuracy"], "seconds", round(fit_seconds, 2), flush=True)
                if size == len(training):
                    path = args.models / "expanded-cic" / f"{model}.joblib"
                    model_info = save_model(path, pipeline, model=model, threshold=threshold, provenance=meta,
                                            protocol="expanded-cic", seed=SEED, validation=winner["selection"]["metrics"],
                                            verified=True)
                    models[model] = {**info, "sha256": model_info["sha256"], "threshold": threshold,
                                     "selection": winner["selection"]}
                write_json(args.output / "learning.json", points)
    write_json(args.output / "frozen.json", {"matrix": meta, "models": models, "trials": trials, "learning": points})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, default=PREPARED)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--models", type=Path, default=MODELS)
    run(parser.parse_args())
