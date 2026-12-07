"""Train raw-capture candidates with capture-group separation and frozen replay."""

import argparse
from pathlib import Path
import json
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_curve
from sklearn.model_selection import GroupKFold, ParameterGrid, StratifiedKFold, train_test_split
from threadpoolctl import threadpool_limits

from network_forensics.data.cicids import write_json
from network_forensics.evaluation.metrics import score_metrics, select_threshold
from network_forensics.evaluation.operating_points import calibration, select_profiles
from network_forensics.models.artifacts import load_model, predict_scores, save_model
from network_forensics.models.anomaly import BenignIsolationForest
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups, make_pipeline

SEED = 565
GROUP_SCHEMA = "raw-pcap-v2"
SETTINGS = {
    "logistic_regression": (LogisticRegression(random_state=SEED, max_iter=500),
                            {"C": [0.1, 1, 10], "class_weight": [None, "balanced"]}),
    "random_forest": (RandomForestClassifier(n_estimators=120, random_state=SEED, n_jobs=2),
                      {"max_depth": [8, 16], "min_samples_leaf": [2, 12], "class_weight": [None, "balanced"]}),
    "hist_gradient_boosting": (HistGradientBoostingClassifier(max_iter=120, random_state=SEED),
                               {"max_leaf_nodes": [15, 31], "min_samples_leaf": [12, 30],
                                "class_weight": [None, "balanced"]}),
}


def singleton(frame):
    return packet_counts(frame).eq(1)


def packet_counts(frame):
    return frame["total_fwd_packets"] + frame["total_backward_packets"]


def fingerprint(frame):
    return feature_groups(model_features(frame, GROUP_SCHEMA))[1]


def cv_splits(group, target, fingerprints):
    splitter = GroupKFold(n_splits=min(5, pd.Series(group).nunique()))
    for train, valid in splitter.split(target, target, group):
        train = train[~np.isin(fingerprints[train], fingerprints[valid])]
        if np.unique(target[train]).size != 2:
            raise ValueError("Removing repeated feature vectors leaves a one-class training fold.")
        yield train, valid


def curve(y, p):
    if len(np.unique(y)) < 2:
        return None
    precision, recall, _ = precision_recall_curve(y, p)
    indices = np.rint(np.linspace(0, len(precision) - 1, min(101, len(precision)))).astype(int)
    return {"precision": precision[indices].tolist(), "recall": recall[indices].tolist()}


def summarize(table, scores, threshold):
    target = table["target"].to_numpy()
    packets = packet_counts(table)
    masks = {"singleton": packets.eq(1), "short_2_to_4": packets.between(2, 4), "long_5_plus": packets.ge(5)}
    family = {}
    for name, rows in table.groupby("detail").indices.items():
        mask = target[rows] == 1
        if mask.any():
            family[str(name)] = score_metrics(target[rows][mask], scores[rows][mask], threshold)
    return {
        "metrics": score_metrics(target, scores, threshold),
        "by_packet_count": {key: score_metrics(target[mask], scores[mask], threshold) for key, mask in masks.items()},
        "by_attack": family,
        "by_capture": {str(key): score_metrics(target[indices], scores[indices], threshold)
                       for key, indices in table.groupby("capture").indices.items()},
        "pr_curve": curve(target, scores),
        "errors_by_protocol": {
            "false_positive": table.loc[(target == 0) & (scores >= threshold), "protocol"].value_counts().to_dict(),
            "false_negative": table.loc[(target == 1) & (scores < threshold), "protocol"].value_counts().to_dict(),
        },
    }


def build_classifier(name, params):
    classifier = type(SETTINGS[name][0])(**(SETTINGS[name][0].get_params() | params))
    return make_pipeline(classifier, name)


def pick_candidate(table, schema, name, *, grouped=True):
    features = model_features(table, schema)
    labels = table["target"].to_numpy()
    keys = feature_groups(features)[1]
    splits = list(cv_splits(table["group"], labels, keys) if grouped else
                  StratifiedKFold(5, shuffle=True, random_state=SEED).split(features, labels))
    reports = []
    selected = None
    start = perf_counter()
    for params in ParameterGrid(SETTINGS[name][1]):
        oof = np.full(len(labels), np.nan)
        for train, valid in splits:
            pipeline = build_classifier(name, params)
            pipeline.fit(features.iloc[train], labels[train])
            oof[valid] = predict_scores(pipeline, features.iloc[valid])
        threshold, constraint = select_threshold(labels, oof)
        metric = score_metrics(labels, oof, threshold)
        rank = (constraint["constraints_met"], metric["f1"] or 0, -(metric["fpr"] or 0))
        reports.append({"params": params, "validation": metric, "joint_constraint": constraint})
        if selected is None or rank > selected[0]:
            selected = rank, params, oof, threshold, constraint
    _, params, scores, threshold, constraint = selected
    pipeline = build_classifier(name, params).fit(features, labels)
    profiles = select_profiles(labels, scores)
    result = {
        "schema": schema, "folds": len(splits), "training_seconds": perf_counter() - start,
        "params": params, "threshold": threshold, "joint_constraint": constraint,
        "grid": reports, "validation": summarize(table, scores, threshold),
        "validation_profiles": {key: score_metrics(labels, scores, value) if value is not None else None
                                for key, value in profiles.items()},
        "validation_calibration": calibration(labels, scores),
    }
    return pipeline, result, scores


def fit_anomaly(benign):
    ranker = BenignIsolationForest(n_estimators=120, random_state=SEED, n_jobs=2)
    return make_pipeline(ranker, "isolation_forest").fit(benign)


def anomaly_experiment(dev, test):
    train = model_features(dev, GROUP_SCHEMA)
    target = dev["target"].to_numpy()
    oof = np.full(len(target), np.nan)
    for fitting, validation in cv_splits(dev["group"], target, fingerprint(dev)):
        benign = fitting[target[fitting] == 0]
        oof[validation] = fit_anomaly(train.iloc[benign]).score_samples(train.iloc[validation])
    benign = train.loc[target == 0]
    fitted = fit_anomaly(benign)
    test_scores = fitted.score_samples(model_features(test, GROUP_SCHEMA))
    cutoff = 0.99
    return fitted, {"threshold": cutoff, "validation": summarize(dev, oof, cutoff),
                    "holdout": summarize(test, test_scores, cutoff),
                    "scope": "Benign-only Isolation Forest. Scores are ranks relative to the benign reference."}


def timed_scores(pipeline, features):
    start = perf_counter()
    scores = predict_scores(pipeline, features)
    return scores, perf_counter() - start


def development_sample(cohort):
    available = cohort.loc[cohort["split"].eq("dev")].reset_index(drop=True)
    sampled = pd.concat([rows.sample(min(len(rows), 8_000), random_state=SEED)
                         for _, rows in available.groupby(["capture", "target"])], ignore_index=True)
    return available, sampled


def standard_80(cohort):
    _, cohort = development_sample(cohort)
    train, test = train_test_split(cohort, test_size=0.2, random_state=SEED, stratify=cohort["target"])
    result = {"seed": SEED, "train_rows": len(train), "test_rows": len(test),
              "train_capture_groups": sorted(train["group"].unique()), "test_capture_groups": sorted(test["group"].unique()),
              "near_duplicate_test_rows": int(np.isin(fingerprint(test), fingerprint(train)).sum()), "models": {}}
    for name in SETTINGS:
        pipeline, model, _ = pick_candidate(train, GROUP_SCHEMA, name, grouped=False)
        scores, elapsed = timed_scores(pipeline, model_features(test, GROUP_SCHEMA))
        model["holdout"] = summarize(test, scores, model["threshold"])
        model["holdout"]["inference_seconds"] = elapsed
        result["models"][name] = model
    return result


def benchmark(cohort, sources, out, bundle_dir):
    out.mkdir(parents=True, exist_ok=True)
    raw_dev, dev = development_sample(cohort)
    raw_test = cohort.loc[cohort["split"].eq("test")].reset_index(drop=True)
    # Separate family/device groups before removing feature recurrences across evaluation boundaries.
    if set(dev["group"]) & set(raw_test["group"]):
        raise ValueError("Capture groups overlap between model development and test.")
    expanded = fingerprint(dev)
    test = raw_test.loc[~np.isin(fingerprint(raw_test), expanded)].reset_index(drop=True)
    if dev["target"].nunique() != 2 or test["target"].nunique() != 2:
        raise ValueError("Independent model development and test each require both observed classes.")
    result = {"sources": sources, "seed": SEED, "development_available_rows": len(raw_dev),
              "development_rows": len(dev), "development_class_counts": dev["target"].value_counts().to_dict(),
              "development_sampling_cap_per_capture_class": 8_000, "holdout_rows": len(test),
              "holdout_near_duplicates_removed": len(raw_test) - len(test), "candidates": {}, "baselines": {}}
    fitted = {}
    start = perf_counter()
    for schema, name in [
        ("legacy", "hist_gradient_boosting"), *[(GROUP_SCHEMA, name) for name in SETTINGS],
        ("singleton-packet", "hist_gradient_boosting"),
    ]:
        subset = dev.loc[singleton(dev)].reset_index(drop=True) if schema == "singleton-packet" else dev
        if subset["target"].nunique() != 2 or subset["group"].nunique() < 3:
            result["packet_unverified"] = "Too few independent capture groups or only one class among singleton labels."
            continue
        try:
            pipeline, evidence, scores = pick_candidate(subset, schema, name)
        except ValueError as error:
            if schema != "singleton-packet":
                raise
            result["packet_unverified"] = str(error)
            continue
        identifier = f"{schema}/{name}"
        print(identifier, evidence["validation"]["metrics"], flush=True)
        fitted[identifier] = (pipeline, evidence, scores)
        result["candidates"][identifier] = evidence

    eligible = {key: value for key, value in fitted.items() if value[1]["schema"] == GROUP_SCHEMA}
    preferred = max(eligible, key=lambda key: (
        eligible[key][1]["joint_constraint"]["constraints_met"],
        eligible[key][1]["validation"]["metrics"]["f1"],
    ))
    result["validation_preferred"] = preferred
    result["fit_and_selection_seconds"] = perf_counter() - start

    for path in sorted(Path("models/release/grouped").glob("*.joblib")):
        model, metadata = load_model(path)
        for name, sample in (("holdout", test), ("historical_external", cohort[cohort["split"] == "diagnostic"])):
            if not len(sample):
                continue
            scores, seconds = timed_scores(model, model_features(sample, "legacy"))
            entry = result["baselines"].setdefault(path.stem, {})
            entry[name] = summarize(sample, scores, metadata["threshold"])
            entry[name]["inference_seconds"] = seconds

    provenance = {"source": "IoT-23v2", "captures": [row for row in sources if row["split"] == "dev"]}
    for key, (pipeline, evidence, scores) in fitted.items():
        schema, name = key.split("/")
        threshold = evidence["threshold"]
        sample = test.loc[singleton(test)].reset_index(drop=True) if schema == "singleton-packet" else test
        seen = feature_groups(model_features(dev, schema))[1]
        overlap = np.isin(feature_groups(model_features(sample, schema))[1], seen)
        evidence["holdout_schema_overlap_rows"] = int(overlap.sum())
        if len(sample):
            held_scores, elapsed = timed_scores(pipeline, model_features(sample, schema))
            evidence["holdout"] = summarize(sample, held_scores, threshold)
            evidence["holdout"]["inference_seconds"] = elapsed
            evidence["holdout_disjoint"] = summarize(sample.loc[~overlap], held_scores[~overlap], threshold)
            evidence["holdout_calibration"] = calibration(sample["target"].to_numpy(), held_scores)
        historical = cohort.loc[cohort["split"].eq("diagnostic")]
        if schema == "singleton-packet":
            historical = historical.loc[singleton(historical)]
        if len(historical):
            external_scores, elapsed = timed_scores(pipeline, model_features(historical, schema))
            evidence["historical_external"] = summarize(historical, external_scores, threshold)
            evidence["historical_external"]["inference_seconds"] = elapsed
        if schema != "legacy":
            protocol = "raw-pcap" if schema == GROUP_SCHEMA else "singleton"
            saved = save_model(bundle_dir / protocol / f"{name}.joblib", pipeline, model=name, threshold=threshold,
                               protocol=protocol, seed=SEED, provenance=provenance,
                               validation=evidence["validation"]["metrics"], verified=True, feature_schema=schema)
            evidence["artifact_sha256"] = saved["sha256"]

    packet_key = "singleton-packet/hist_gradient_boosting"
    if packet_key in fitted:
        packet_model, packet_evidence, packet_oof = fitted[packet_key]
        flow_model, flow_evidence, flow_oof = fitted[preferred]
        routed = flow_oof.copy()
        routed[singleton(dev)] = packet_oof
        cutoff, gate = select_threshold(dev["target"], routed)
        routed_test, _ = timed_scores(flow_model, model_features(test, GROUP_SCHEMA))
        mask = singleton(test)
        if mask.any():
            routed_test[mask] = predict_scores(packet_model, model_features(test.loc[mask], "singleton-packet"))
        result["routing"] = {"policy": "Use the packet model on singleton flows and the preferred flow model otherwise.",
                             "validation": summarize(dev, routed, cutoff), "joint_constraint": gate,
                             "holdout": summarize(test, routed_test, cutoff)}
    anomaly, result["anomaly"] = anomaly_experiment(dev, test)
    save_model(bundle_dir / "anomaly" / "isolation_forest.joblib", anomaly, model="isolation_forest",
               threshold=result["anomaly"]["threshold"], protocol="anomaly", seed=SEED, provenance=provenance,
               validation=result["anomaly"]["validation"]["metrics"], verified=True, feature_schema=GROUP_SCHEMA,
               score_kind="anomaly")
    write_json(out / "evidence.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cohort-dir", type=Path, default=Path("data/processed/raw-ml"))
    parser.add_argument("--output", type=Path, default=Path("results/experiments/raw-ml"))
    parser.add_argument("--models", type=Path, default=Path("models/raw-ml"))
    parser.add_argument("--standard-80-only", action="store_true")
    args = parser.parse_args()
    table = pd.read_parquet(args.cohort_dir / "cohort.parquet")
    sources = json.loads((args.cohort_dir / "sources.json").read_text())
    with threadpool_limits(limits=2):
        if args.standard_80_only:
            args.output.mkdir(parents=True, exist_ok=True)
            write_json(args.output / "standard-80.json", standard_80(table))
        else:
            benchmark(table, sources, args.output, args.models)


if __name__ == "__main__":
    main()
