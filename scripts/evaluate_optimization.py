"""Evaluate frozen optimized models and produce versioned dashboard evidence."""

import argparse
from datetime import UTC, datetime
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from optimize_detection import RELEASE, SCHEMA, SPACES, audit, operating_profiles, run_scores
from train_raw_ml import fingerprint, packet_counts, singleton
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.evaluation.performance import SCHEMA as VERSION, curves, validate
from network_forensics.inference.ensemble import COMPONENTS, score_policy
from network_forensics.models.artifacts import load_model
from network_forensics.models.raw_features import model_features

EXPERIMENT = "capture-optimization-565-v1"
NEW = "Optimized ensemble"
OLD = "Prior weighted ensemble"
ALIASES = {"lr": "Logistic Regression", "boost": "Histogram Gradient Boosting", "forest": "Random Forest",
           "packet": "Singleton classifier", "anomaly": "Anomaly ranker"}


def read(path):
    return json.loads(path.read_text())


def evaluation_reference(path, member):
    dataset = Path("data/raw/GeneratedLabelledFlows.zip")
    report, flows, pairs = compare_reference(path, dataset, member, resolution="second" if member=="Monday" else "minute",
                                              enriched=True)
    if not report["verified"]:
        raise ValueError("Diagnostic CIC label parity did not validate.")
    frame = flows.merge(pairs[["flow_id", "original_label"]], on="flow_id", validate="one_to_one")
    frame["target"] = frame["original_label"].ne("BENIGN").astype(int)
    frame["detail"] = frame["original_label"]
    frame["capture"] = path.name
    frame["group"] = "CIC diagnostic"
    return frame, {"capture_sha256": report["capture_sha256"], "raw_records": report["extraction"]["packets"],
                   "extracted_flows": len(flows), "matched_rows": len(frame),
                   "unsupported_packets": report["extraction"]["unsupported_packets"]}


def metric_groups(frame, scores, cutoff, groups):
    label = frame["target"].to_numpy()
    return {str(group): {**score_metrics(label[indexes], scores[indexes], cutoff),
                         "malicious": int(label[indexes].sum()), "benign": len(indexes) - int(label[indexes].sum())}
            for group, indexes in groups.items()}


def record(frame, scores, profiles, elapsed=None, *, calibrate=True):
    target = frame["target"].to_numpy()
    profiles = {name: score_metrics(target, scores, entry["threshold"]) for name, entry in profiles.items()}
    cutoff = profiles["Balanced"]["threshold"]
    packet_size = np.select([singleton(frame), packet_counts(frame).between(2, 4)], ["Singleton", "2 to 4"], default="5 or more")
    attack = frame.loc[frame["target"].eq(1)].groupby("detail").groups
    result = {"profiles": profiles, "curve": curves(target, scores, [entry["threshold"] for entry in profiles.values()],
                                                     calibrate=calibrate),
              "by_attack": metric_groups(frame, scores, cutoff, attack),
              "by_capture": metric_groups(frame, scores, cutoff, frame.groupby("capture").indices),
              "by_length": metric_groups(frame, scores, cutoff, pd.Series(packet_size).groupby(packet_size).indices),
              "inference_seconds": elapsed}
    return result


def cohort(frame, label, protocol, results, provenance=None):
    return {"label": label, "protocol": protocol, "rows": len(frame),
            "classes": {str(key): int(value) for key, value in frame["target"].value_counts().items()},
            "results": results, "audit": audit(frame), "provenance": provenance or {}}


def agreement(scores, results):
    names = list(scores)
    pairs = []
    for index, left in enumerate(names):
        for right in names[index:]:
            a, b = scores[left], scores[right]
            overlap = np.isfinite(a) & np.isfinite(b)
            a_flag = a[overlap] >= results[left]["profiles"]["Balanced"]["threshold"]
            b_flag = b[overlap] >= results[right]["profiles"]["Balanced"]["threshold"]
            n = int(overlap.sum())
            same = int((a_flag == b_flag).sum())
            pairs.append({"first": left, "second": right, "covered": n, "agreement": same/n if n else None})
    return pairs


def frozen_score(frame, bundle, key):
    estimator, metadata = bundle
    schema = metadata.get("feature_schema", "legacy")
    row_mask = singleton(frame).to_numpy() if schema == "singleton-packet" else np.ones(len(frame), dtype=bool)
    start = perf_counter()
    values = np.full(len(frame), np.nan)
    values[row_mask] = run_scores(estimator, model_features(frame.loc[row_mask], schema), key)
    return values, perf_counter() - start


def replay(frame, deployed, baseline, optimized, original, legacy, profiles):
    outputs, results, scored = {}, {}, {}
    for folder, models in (("Optimized", optimized), ("Prior", original)):
        values = {}
        for key, bundle in models.items():
            score, elapsed = frozen_score(frame, bundle, key)
            values[key] = score, elapsed
            points = profiles[key]["profiles"] if folder == "Optimized" else {"Balanced": {"threshold": bundle[1]["threshold"]}}
            label = f"{folder} {ALIASES[key]}"
            results[label] = record(frame, score, points, elapsed, calibrate=key != "anomaly")
            if key != "anomaly":
                scored[label] = score
        outputs[folder] = values
    for name, bundle in legacy.items():
        score, elapsed = frozen_score(frame, bundle, name)
        results[f"CIC {name}"] = record(frame, score, {"Balanced": {"threshold": bundle[1]["threshold"]}}, elapsed)
    for name, family, config in [(NEW, "Optimized", deployed), (OLD, "Prior", baseline)]:
        dataset = outputs[family]
        start = perf_counter()
        value = score_policy(config, {key: scores for key, (scores, _) in dataset.items()}, singleton(frame))
        processing = perf_counter() - start
        required = {key for branch in config["branches"] for key in branch["inputs"]}
        elapsed = sum(dataset[key][1] for key in required) + processing
        results[name] = record(frame, value, config.get("profiles", {"Balanced": {"threshold": config["threshold"]}}),
                               elapsed, calibrate=False)
        scored[name] = value
    return results, agreement(scored, results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, default=Path("results/experiments/final-optimization"))
    parser.add_argument("--models", type=Path, default=Path("models/optimization"))
    parser.add_argument("--output", type=Path, default=Path("reports/paper"))
    parser.add_argument("--independent", type=Path, default=Path("data/processed/optimization-independent/cohort.parquet"))
    args = parser.parse_args()
    run = args.run
    policy = read(run / "ensemble.json")
    baseline_path = RELEASE / "ensemble.json"
    base = read(baseline_path)
    meta = read(run / "models.json")
    trial_rows = read(run / "trials.json")
    for trial in trial_rows:
        trial["experiment_id"] = EXPERIMENT
        trial["model_version"] = "search-v1"
        trial["dataset_id"] = "IoT-23/CIC raw development"
        trial["estimator"] = ALIASES.get(trial["model"], "Ensemble")
    trials = {"schema": VERSION, "experiment": EXPERIMENT, "trials": trial_rows, "search_spaces": SPACES,
              "method": "Seeded random sample plus incumbent parameters and a discrete ensemble strategy grid."}
    dev = pd.read_parquet(run / "development.parquet")
    optimized = {key: load_model(args.models / (info["path"]+".joblib")) for key, info in meta.items()}
    original = {key: load_model(RELEASE / (path+".joblib")) for key, path in COMPONENTS.items()}
    legacy = {name: load_model(RELEASE / "grouped" / (path + ".joblib")) for name, path in
              (("Logistic Regression", "logistic_regression"), ("Random Forest", "random_forest"),
               ("Histogram Gradient Boosting", "hist_gradient_boosting"))}
    models = {NEW: {"artifact": file_sha256(run/"ensemble.json"), "schema": SCHEMA, "role": "Unified ML"},
              OLD: {"artifact": file_sha256(baseline_path), "schema": SCHEMA, "role": "Prior ensemble"}}
    for folder, bundles in (("Optimized", optimized), ("Prior", original)):
        for key, (_, item) in bundles.items():
            name = f"{folder} {ALIASES[key]}"
            models[name] = {"artifact": item["sha256"], "schema": item["features"] and item.get("feature_schema", "legacy"),
                            "role": "Anomaly evidence" if key == "anomaly" else "Singleton-only" if key=="packet" else "Flow classifier",
                            "bundle": f"{item['protocol']}/{item['model']}"}
    for key, (_, item) in legacy.items():
        models["CIC "+key] = {"artifact": item["sha256"], "schema": "legacy", "role": "Original baseline",
                              "bundle": f"{item['protocol']}/{item['model']}"}
    coh = {}
    with threadpool_limits(limits=2):
        grouped = dict(np.load(run / "grouped-scores.npz"))
        fusion = score_policy(policy, grouped, singleton(dev))
        grouped_rows = {f"Optimized {ALIASES[key]}": record(dev, values, meta[key]["profiles"], calibrate=key!="anomaly")
                        for key, values in grouped.items()}
        grouped_rows[NEW] = record(dev, fusion, policy["profiles"], calibrate=False)
        coh["grouped"] = cohort(dev, "IoT-23 + CIC development", "Grouped out-of-fold validation", grouped_rows,
                                read(run/"development.json")["provenance"])
        stratified = pd.read_parquet(run/"standard-reference.parquet")
        conventional = dict(np.load(run/"standard-scores.npz"))
        points = read(run/"standard-profiles.json")
        standard = {}
        for key, score in conventional.items():
            label = f"Stratified {ALIASES[key]}"
            models[label] = {"artifact": read(run/"standard-metadata.json").get("artifact_digests", {}).get(key),
                             "schema": SCHEMA, "role": "Separate 80/20 research refit"}
            standard[label] = record(stratified, score, points[key])
        coh["standard"] = cohort(stratified, "IoT-23 + CIC development pool", "Stratified 80/20 held-out",
                                 standard, read(run/"standard-metadata.json"))
        selected = pd.read_parquet(args.independent)
        overlap = np.isin(fingerprint(selected), fingerprint(dev))
        independent = selected.loc[~overlap].reset_index(drop=True)
        chi, independent_agreement = replay(independent, policy, base, optimized, original, legacy, meta)
        coh["independent"] = cohort(independent, "Kenjiro + Somfy (IoT-23v2)", "Untouched capture-group holdout", chi,
                                    {"rounded_overlap_removed": int(overlap.sum()),
                                     "sources": read(args.independent.with_name("sources.json"))})
        coh["independent"]["measured_details"] = {"agreement": independent_agreement}
        past = Path("data/processed/ensemble-independent/cohort.parquet")
        if past.exists():
            earlier = pd.read_parquet(past)
            earlier = earlier.loc[~np.isin(fingerprint(earlier), fingerprint(dev))].reset_index(drop=True)
            results, paired = replay(earlier, policy, base, optimized, original, legacy, meta)
            coh["earlier_iot"] = cohort(earlier, "Okiru + Somfy (IoT-23v2)", "Previously published replay", results)
            coh["earlier_iot"]["measured_details"] = {"agreement": paired}
        for filename in ("Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
            day = filename.split("-")[0]
            frame, provenance = evaluation_reference(Path("data/raw")/filename, day)
            results, paired = replay(frame, policy, base, optimized, original, legacy, meta)
            coh[filename] = cohort(frame, filename, "Previously examined cross-dataset diagnostic replay", results, provenance)
            coh[filename]["measured_details"] = {"agreement": paired}
    data = {"schema": VERSION, "experiment": EXPERIMENT, "recorded_utc": datetime.now(UTC).isoformat(),
            "policy_sha256": file_sha256(baseline_path), "recommended": OLD, "default_cohort": "independent",
            "models": models, "cohorts": coh, "policy": policy, "deployed_policy": base,
            "training": read(run/"development.json"),
            "historical": {"evaluation": "EXPERIMENT_EVIDENCE.json", "ensemble": "ENSEMBLE_EVIDENCE.json"}}
    validate(data, trials)
    write_json(args.output/"FINAL_EVALUATION.json", data)
    write_json(args.output/"FINAL_TRIALS.json", trials)
    print("Published", len(trial_rows), "trials and", len(coh), "labeled cohorts.", flush=True)


if __name__ == "__main__":
    main()
