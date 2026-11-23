"""Train and compare pipelines using standard and duplicate-grouped holdouts."""

from collections import Counter
from pathlib import Path
import json
import sys
from time import perf_counter

import numpy as np
import pandas as pd
from scipy.stats import loguniform
from sklearn.base import clone
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, make_scorer
from sklearn.model_selection import RandomizedSearchCV, StratifiedGroupKFold, StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from threadpoolctl import threadpool_limits

try:
    import resource
except ImportError:
    resource = None

from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.metrics import score_metrics, select_threshold
from network_forensics.extraction.schema import EXTRACTOR, EXTRACTOR_VERSION, FEATURES, SCHEMA_HASH
from network_forensics.models.artifacts import predict_scores, save_model
from network_forensics.preprocessing.schema import project_features

MODEL_NAMES = ("logistic_regression", "random_forest", "hist_gradient_boosting")
F1 = make_scorer(f1_score, pos_label=1, zero_division=0)


def model_specs(seed):
    return {
        "logistic_regression": (
            LogisticRegression(max_iter=500, random_state=seed),
            {"C": loguniform(0.02, 100), "class_weight": [None, "balanced"]},
        ),
        "random_forest": (
            RandomForestClassifier(random_state=seed, n_jobs=1),
            {"n_estimators": [60, 100, 160], "max_depth": [12, 20, None],
             "min_samples_split": [2, 5, 10], "min_samples_leaf": [1, 2, 4],
             "max_features": ["sqrt", 0.65], "class_weight": [None, "balanced"]},
        ),
        "hist_gradient_boosting": (
            HistGradientBoostingClassifier(random_state=seed, early_stopping=False),
            {"max_iter": [100, 160, 240], "learning_rate": [0.05, 0.1, 0.18],
             "max_leaf_nodes": [15, 31, 63], "min_samples_leaf": [15, 30, 50],
             "l2_regularization": [0, 0.1, 1], "class_weight": [None, "balanced"]},
        ),
    }


def make_pipeline(classifier, name):
    steps = [("impute", SimpleImputer(strategy="median", keep_empty_features=True))]
    if name == "logistic_regression":
        steps.extend([("log1p", FunctionTransformer(np.log1p, feature_names_out="one-to-one")), ("scale", StandardScaler())])
    return Pipeline([*steps, ("classifier", classifier)])


def feature_groups(features):
    complete = features.fillna(-1)
    exact = pd.util.hash_pandas_object(complete, index=False).to_numpy()
    raw = complete.to_numpy()
    factor = np.power(10.0, 2 - np.floor(np.log10(np.maximum(raw, 1e-12))))
    near = pd.DataFrame(np.round(raw * factor) / factor, columns=features.columns)
    rounded = pd.util.hash_pandas_object(near, index=False).to_numpy()
    return exact, rounded


def _group_cv(labels, groups, seed, folds):
    for candidate_seed in range(seed, seed + 12):
        splitter = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=candidate_seed)
        splits = list(splitter.split(np.zeros(len(labels)), labels, groups))
        if all(len(np.unique(labels[va])) == len(np.unique(labels[tr])) == 2 for tr, va in splits):
            return splits
    raise ValueError("Grouped splits could not keep both classes in each fold. Use a larger or more varied cohort.")


def partitions(labels, exact, near, protocol, seed, folds=5):
    indexes = np.arange(len(labels))
    if protocol == "standard":
        training, test = train_test_split(indexes, test_size=0.2, random_state=seed, stratify=labels)
        cv = list(StratifiedKFold(n_splits=folds, shuffle=True, random_state=seed).split(training, labels[training]))
    elif protocol == "grouped":
        options = _group_cv(labels, near, seed, 5)
        training, test = min(options, key=lambda pair: (
            abs(len(pair[1]) / len(labels) - 0.2) + abs(labels[pair[1]].mean() - labels.mean())
        ))
        cv = _group_cv(labels[training], near[training], seed, folds)
        if np.intersect1d(exact[training], exact[test]).size or np.intersect1d(near[training], near[test]).size:
            raise ValueError("Feature duplicate group leaked into the holdout.")
        if any(np.intersect1d(near[training][a], near[training][b]).size for a, b in cv):
            raise ValueError("Feature duplicate group leaked across a cross-validation fold.")
    else:
        raise ValueError(f"Unknown protocol {protocol}.")
    return training, test, cv


def _evaluate_model(name, spec, x_train, y_train, x_test, y_test, folds, budget, seed, jobs, max_fpr, min_recall):
    classifier, grid = spec
    pipeline = make_pipeline(classifier, name)
    search = RandomizedSearchCV(
        pipeline, {f"classifier__{key}": value for key, value in grid.items()},
        n_iter=budget, scoring=F1, cv=folds, n_jobs=jobs, random_state=seed,
        error_score="raise", refit=True, return_train_score=False,
    )
    start = perf_counter()
    with threadpool_limits(limits=2):
        search.fit(x_train, y_train)
        best = search.best_estimator_
        oof = cross_val_predict(best, x_train, y_train, cv=folds, method="predict_proba", n_jobs=jobs)[:, 1]
        threshold, constraints = select_threshold(y_train, oof, max_fpr=max_fpr, min_recall=min_recall)
        fit_time = perf_counter() - start
        start = perf_counter()
        scores = predict_scores(best, x_test)
        inference_seconds = perf_counter() - start
        train_fold, validation_fold = folds[0]
        importance_model = clone(best).fit(x_train.iloc[train_fold], y_train[train_fold])
        sample = np.random.default_rng(seed).choice(validation_fold, min(len(validation_fold), 3500), replace=False)
        imp = permutation_importance(
            importance_model, x_train.iloc[sample], y_train[sample], scoring=F1, n_repeats=3,
            random_state=seed, n_jobs=1,
        )
    result = {
        "model": name, "best_hyperparameters": search.best_params_, "cv_f1": float(search.best_score_),
        "threshold_rule": constraints,
        "validation_default": score_metrics(y_train, oof, 0.5),
        "validation_selected": score_metrics(y_train, oof, threshold),
        "test_default": score_metrics(y_test, scores, 0.5),
        "test_selected": score_metrics(y_test, scores, threshold),
        "selection_threshold": threshold, "fit_tune_seconds": fit_time,
        "inference_seconds": inference_seconds, "flows_per_second": len(scores) / max(inference_seconds, 1e-9),
        "importance_validation_rows": len(sample),
        "peak_process_rss_mib": (
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (2**20 if sys.platform == "darwin" else 2**10)
            if resource is not None else None
        ),
    }
    importance = pd.DataFrame({"feature": FEATURES, "f1_decrease_mean": imp.importances_mean, "std": imp.importances_std})
    return best, result, scores, pd.DataFrame(search.cv_results_), importance, oof


def _is_compatible(report, provenance):
    return (
        report.get("verified") is True and report.get("schema_hash") == SCHEMA_HASH
        and report.get("extractor") == EXTRACTOR and report.get("extractor_version") == EXTRACTOR_VERSION
        and report.get("reference_sha256") in provenance.get("sha256", {}).values()
    )


def train(prepared, output, models, *, compatibility=None, protocol="both", seed=565, budget=5, jobs=1,
          max_fpr=0.01, min_recall=0.95, model_names=MODEL_NAMES, progress=print, folds=5):
    prepared, output, models = map(Path, (prepared, output, models))
    provenance = json.loads((prepared / "provenance.json").read_text(encoding="utf-8"))
    if not 1 <= budget <= 30 or not 1 <= jobs <= 4 or not 0 <= max_fpr <= 1 or not 0 <= min_recall <= 1:
        raise ValueError("Use a budget from 1 to 30, 1 to 4 jobs, and threshold constraints between 0 and 1.")
    if provenance.get("schema_hash") != SCHEMA_HASH or provenance.get("prepared_sha256") != file_sha256(prepared / "flows.parquet"):
        raise ValueError("Prepared dataset has changed or uses a different schema. Prepare it again.")
    report = json.loads(Path(compatibility).read_text(encoding="utf-8")) if compatibility else {}
    verified = _is_compatible(report, provenance)
    if compatibility and not verified:
        raise ValueError("Schema verification failed or the report does not belong to this reference data.")
    if verified:
        provenance["compatibility"] = {key: report[key] for key in ("capture", "capture_sha256", "reference_sha256", "structurally_matched_pairs")}
    dataset = pd.read_parquet(prepared / "flows.parquet")
    x, y = project_features(dataset), dataset["target"].to_numpy()
    if set(y) != {0, 1} or np.bincount(y).min() < folds + 2:
        raise ValueError("Training requires enough observations of both classes for the requested cross-validation.")
    exact, near = feature_groups(x)
    counts = pd.DataFrame({"exact": exact, "target": y}).groupby("exact")["target"].agg(["size", "nunique"])
    summary = {"rows": len(x), "distinct_exact": int(len(counts)), "distinct_near": int(np.unique(near).size),
               "rows_in_repeated_exact_groups": int(counts.loc[counts["size"] > 1, "size"].sum()),
               "conflicting_exact_groups": int((counts["nunique"] > 1).sum()), "verified_schema": verified,
               "seed": seed, "budget_per_model": budget, "folds": folds, "protocols": {}}
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "dataset.json", provenance)
    summary["duplicate_excess_rate"] = (len(x) - len(counts)) / len(x)
    for method in ("standard", "grouped") if protocol == "both" else (protocol,):
        tr, te, cv = partitions(y, exact, near, method, seed, folds)
        folder = output / method
        folder.mkdir(parents=True, exist_ok=True)
        overlap = np.isin(exact[te], exact[tr])
        info = {"train": len(tr), "test": len(te), "test_fraction": len(te) / len(x),
                "train_labels": dict(Counter(y[tr].astype(str))), "test_labels": dict(Counter(y[te].astype(str))),
                "exact_overlap_rows": int(overlap.sum()), "near_overlap_rows": int(np.isin(near[te], near[tr]).sum()),
                "folds": [{"training": len(a), "validation": len(b), "malicious": int(y[tr][b].sum())} for a, b in cv],
                "models": []}
        columns = ["original_label", "capture_file", "source_row", "source_ip", "source_port",
                   "destination_ip", "destination_port", "protocol", "timestamp"]
        test_predictions = pd.concat(
            [dataset.iloc[te].reindex(columns=columns).reset_index(drop=True), x.iloc[te].reset_index(drop=True)], axis=1,
        )
        test_predictions.insert(0, "prepared_row", te)
        test_predictions["target"] = y[te]
        validation = pd.DataFrame({"prepared_row": tr, "target": y[tr]})
        split = np.full(len(x), "training", dtype=object)
        split[te] = "test"
        fold_indexes = np.full(len(x), -1, dtype=int)
        for index, (_, valid) in enumerate(cv):
            fold_indexes[tr[valid]] = index
        pd.DataFrame({"prepared_row": np.arange(len(x)), "partition": split, "validation_fold": fold_indexes}).to_csv(folder / "split.csv", index=False)
        for name in model_names:
            progress(f"{method}: fitting {name}", flush=True)
            best, result, scores, candidates, importance, oof = _evaluate_model(
                name, model_specs(seed)[name], x.iloc[tr], y[tr], x.iloc[te], y[te], cv,
                budget, seed, jobs, max_fpr, min_recall,
            )
            save_model(models / method / f"{name}.joblib", best, model=name, threshold=result["selection_threshold"],
                       provenance=provenance, protocol=method, seed=seed, validation=result["validation_selected"], verified=verified)
            candidates.to_csv(folder / f"{name}_search.csv", index=False)
            importance.to_csv(folder / f"{name}_importance.csv", index=False)
            test_predictions[name] = scores
            validation[name] = oof
            info["models"].append(result)
            write_json(folder / f"{name}_metrics.json", result)
        selected = max(info["models"], key=lambda item: (
            item["threshold_rule"]["constraints_met"], item["validation_selected"]["f1"] or 0,
            -(item["validation_selected"]["fpr"] or 0), item["cv_f1"],
        ))
        info["selected_model"] = selected["model"]
        test_predictions.to_parquet(folder / "test_scores.parquet", index=False)
        validation.to_parquet(folder / "validation_scores.parquet", index=False)
        summary["protocols"][method] = info
        write_json(output / "training.json", summary)
    preferred = "grouped" if "grouped" in summary["protocols"] else next(iter(summary["protocols"]))
    selected = {"protocol": preferred, "model": summary["protocols"][preferred]["selected_model"]}
    write_json(models / "recommended.json", selected)
    return summary
