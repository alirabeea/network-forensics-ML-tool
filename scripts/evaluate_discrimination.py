"""Compare frozen classifiers with no-skill controls on natural and balanced cohorts."""

import argparse
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits

from evaluate_optimization import agreement, cohort, evaluation_reference, frozen_score, read, record
from train_discrimination import ENSEMBLE, FEATURE_SETS, MODEL_DIR, OUTPUT
from train_raw_ml import singleton
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.discrimination import BASELINES, balanced_sample, baseline_scores, score_mass
from network_forensics.evaluation.operating_points import calibration
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.inference.ensemble import load_policy, policy_components, score_logit, score_policy
from network_forensics.models.artifacts import load_model
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups

SEED = 565
RELEASE = Path("models/release")
CANDIDATES = {"logistic_regression": "Capture-balanced Logistic Regression",
              "random_forest": "Capture-balanced Random Forest",
              "hist_gradient_boosting": "Capture-balanced Histogram Gradient Boosting"}


def estimate(frame, artifact, memo, key):
    if artifact not in memo:
        metadata = load_model(artifact)
        kind = "anomaly" if metadata[1].get("score_kind") == "anomaly" else key
        values, elapsed = frozen_score(frame, metadata, kind)
        memo[artifact] = (values, metadata[1]["threshold"], elapsed)
    return memo[artifact]


def released(frame, archived, directory):
    results, memo = {}, {}
    for model, item in archived["models"].items():
        if bundle := item.get("bundle"):
            path = directory / (bundle + ".joblib")
            results[model] = estimate(frame, path, memo, model)
    for model, policy_file in ((archived["recommended"], "ensemble.json"), ("Optimized ensemble", "ensemble-optimized.json")):
        config = load_policy(directory, filename=policy_file)
        paths = policy_components(config)
        started = perf_counter()
        values = {key: estimate(frame, directory / (path + ".joblib"), memo, key)
                  for key, path in paths.items()}
        scores = score_policy(config, {key: value[0] for key, value in values.items()}, singleton(frame))
        elapsed = sum(values[key][2] for key in set().union(*(branch["inputs"] for branch in config["branches"])))
        results[model] = scores, config["threshold"], elapsed + perf_counter() - started
    return results


def proposed(frame, frozen, directory):
    results = {}
    for model, item in frozen["models"].items():
        artifact = directory / "capture-balanced" / (model + ".joblib")
        if file_sha256(artifact) != item["sha256"]:
            raise ValueError(f"Candidate changed after the validation freeze: {model}.")
        results[CANDIDATES[model]] = estimate(frame, artifact, {}, model)
    begin = perf_counter()
    parts = [results[CANDIDATES[model]] for model in frozen["members"]]
    values = np.mean([value[0] >= value[1] for value in parts], axis=0)
    times = sum(value[2] for value in parts) + perf_counter() - begin
    results[ENSEMBLE] = values, frozen["threshold"], times
    return results


def evaluations(frame, entries):
    results = {}
    for name, (values, cutoff, duration) in entries.items():
        predicted = record(frame, values, {"Balanced": {"threshold": cutoff}}, duration,
                           calibrate=name not in BASELINES and "ensemble" not in name.lower() and "anomaly" not in name.lower())
        predicted["score_mass"] = score_mass(frame["target"], values)
        results[name] = predicted
    return results


def controls(size, prevalence):
    return {name: (values, .5, None) for name, values in baseline_scores(size, prevalence, SEED).items()}


def capture_report(frame, entries, title, protocol, provenance=None):
    result = cohort(frame, title, protocol, evaluations(frame, entries), provenance)
    scores = {name: pair[0] for name, pair in entries.items() if name not in BASELINES and "anomaly" not in name.lower()}
    result["measured_details"] = {"agreement": agreement(scores, result["results"])}
    return result


def slice_data(frame, scores, indexes):
    return frame.iloc[indexes].reset_index(drop=True), {name: (values[indexes], cutoff, None)
                                                       for name, (values, cutoff, _) in scores.items()}


def profiles(frame):
    modeled = model_features(frame, "raw-pcap-v2")
    result = {}
    for name in ("protocol_number", "total_fwd_packets", "total_backward_packets", "flow_duration",
                 "first_payload_bytes", "first_transport_header_bytes", "syn_count", "ack_count",
                 "source_flows_60s", "source_peer_count_60s", "source_port_count_60s"):
        sample = modeled[name].dropna()
        result[name] = {"median": float(sample.median()) if len(sample) else None,
                        "p95": float(sample.quantile(.95)) if len(sample) else None, "missing": int(modeled[name].isna().sum())}
    exact = feature_groups(modeled)[0]
    collisions = pd.crosstab(exact, frame["target"]).reindex(columns=[0, 1], fill_value=0)
    shared = collisions.loc[collisions.min(axis=1).gt(0)]
    return {"rows": len(frame), "features": result, "mixed_label_exact_vectors": len(shared),
            "flows_in_mixed_label_vectors": int(shared.to_numpy().sum()),
            "minimum_errors_for_deterministic_feature_classifier": int(shared.min(axis=1).sum())}


def calibration_transfer(development, oof, test, frozen, entries):
    result = {}
    for model in frozen["models"]:
        name = CANDIDATES[model]
        values = entries[name][0]
        label = test["target"].to_numpy()
        # Fit a score calibrator to out-of-fold development predictions only.
        fit = LogisticRegression().fit(score_logit(oof[model]).reshape(-1, 1), development["target"])
        transformed = fit.predict_proba(score_logit(values).reshape(-1, 1))[:, 1]
        result[name] = {"before": calibration(label, values), "after": calibration(label, transformed),
                        "slope": float(fit.coef_[0, 0])}
    return result


def raw_replays(archived, frozen, model_dir, paths, *, extra=None):
    output = {}
    for path in paths:
        if not path.is_file():
            continue
        with path.open("rb") as source:
            capture = PcapExtractor().extract(source, enriched=True)
        scores = {**released(capture.flows, archived, RELEASE), **proposed(capture.flows, frozen, model_dir)}
        if extra is not None:
            scores.update(extra(capture.flows))
        output[path.name] = {"packets": capture.stats.packets, "flows": len(capture.flows), "sha256": capture.capture_sha256,
                             "ML_only": {name: {"flags": int((values >= cutoff).sum()),
                                                "top_score": float(np.nanmax(values)) if np.isfinite(values).any() else None}
                                         for name, (values, cutoff, _) in scores.items()}}
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, default=OUTPUT)
    parser.add_argument("--archive", type=Path, default=Path("reports/paper"))
    parser.add_argument("--models", type=Path, default=MODEL_DIR)
    parser.add_argument("--fresh", type=Path, default=Path("data/processed/discrimination-clean-test/cohort.parquet"))
    parser.add_argument("--capture", type=Path, action="append", default=[])
    args = parser.parse_args()
    archived = read(args.archive / "FINAL_EVALUATION.json")
    frozen = read(args.run / "frozen.json")
    training = pd.read_parquet(args.run / "development.parquet")
    oof = np.load(args.run / "scores.npz")
    prevalence = float(training["target"].mean())
    previous = pd.read_parquet("data/processed/optimization-independent/cohort.parquet")
    original_dev = pd.read_parquet("results/experiments/final-optimization/development.parquet")
    project = lambda frame: model_features(frame, "raw-pcap-v2")
    original_hashes = feature_groups(project(original_dev))[1]
    previous = previous.loc[~np.isin(feature_groups(project(previous))[1], original_hashes)].reset_index(drop=True)
    earlier = pd.read_parquet("data/processed/ensemble-independent/cohort.parquet")
    earlier = earlier.loc[~np.isin(feature_groups(project(earlier))[1], original_hashes)].reset_index(drop=True)
    fresh = pd.read_parquet(args.fresh)
    training_hashes = {row["prefix_sha256"] for path in (Path("data/processed/raw-ml/sources.json"),
                       Path("data/processed/discrimination-dev/sources.json")) for row in read(path)}
    if (not fresh["split"].eq("test").all() or set(fresh["capture"]) & (set(training["capture"]) | set(previous["capture"]))
            or any(row["prefix_sha256"] in training_hashes for row in read(args.fresh.with_name("sources.json")))):
        raise ValueError("The independent input includes a previously scored or training capture.")
    overlaps = np.isin(feature_groups(project(fresh))[1], feature_groups(project(training))[1])
    for item in frozen["models"].values():
        subset = list(FEATURE_SETS[item["features"]])
        overlaps |= np.isin(feature_groups(project(fresh)[subset])[1], feature_groups(project(training)[subset])[1])
    provenance = {"source": read(args.fresh.with_name("sources.json")), "matching_rounded_training_vectors": int(overlaps.sum()),
                  "frozen_sha256": file_sha256(args.run / "frozen.json")}
    meta = {name: {"artifact": None, "schema": None, "role": "No-skill baseline"} for name in BASELINES}
    for model, item in frozen["models"].items():
        meta[CANDIDATES[model]] = {"artifact": item["sha256"], "schema": "raw-pcap-v2", "role": "Research flow classifier"}
    meta[ENSEMBLE] = {"artifact": provenance["frozen_sha256"], "schema": "raw-pcap-v2", "role": "Research ensemble"}
    with threadpool_limits(limits=2):
        previous_scores = {**released(previous, archived, RELEASE), **proposed(previous, frozen, args.models),
                           **controls(len(previous), prevalence)}
        old_rows = evaluations(previous, {name: result for name, result in previous_scores.items()
                                         if name in meta})
        prior_mass = {name: score_mass(previous["target"], scores[0]) for name, scores in previous_scores.items()}
        fresh_scores = {**released(fresh, archived, RELEASE), **proposed(fresh, frozen, args.models),
                        **controls(len(fresh), prevalence)}
        cohorts = {
            "fresh_natural": capture_report(fresh, fresh_scores, "Fresh IoT-23v2 recordings",
                                            "Natural matched labels · frozen capture holdout", provenance)
        }
        clean, clean_scores = slice_data(fresh, fresh_scores, np.flatnonzero(~overlaps))
        if len(clean):
            cohorts["fresh_no_overlap"] = capture_report(clean, clean_scores, "Fresh IoT-23v2 without repeated training vectors",
                                                         "Capture holdout · rounded overlap removed", provenance)
        for ident, frame, values in (("kenjiro_balanced", previous, previous_scores), ("fresh_balanced", fresh, fresh_scores)):
            sample, sample_scores = slice_data(frame, values, balanced_sample(frame["target"], SEED))
            if len(sample):
                cohorts[ident] = capture_report(sample, sample_scores, ident.replace("_", " ").title(),
                                                 "Seeded 50/50 diagnostic from frozen predictions",
                                                 {"sampling_seed": SEED, "natural_rows": len(frame)})
        cohorts["capture_balanced_development"] = capture_report(training, {
            **{name: (oof[name], .5, None) for name in BASELINES},
            **{name: (oof[model], frozen["models"][model]["threshold"], None) for model, name in CANDIDATES.items()},
            ENSEMBLE: (oof[ENSEMBLE], frozen["threshold"], None)}, "Expanded development",
            "Five capture-group folds · selection evidence", frozen["provenance"])
        updates = {"independent": {"results": old_rows, "score_mass": prior_mass,
                                   "protocol": "Previously inspected capture-group diagnostic",
                                   "measured_details": {"agreement": agreement(
                                       {name: entry[0] for name, entry in previous_scores.items() if name not in BASELINES},
                                       evaluations(previous, previous_scores))}}}
        for name, frame in (("grouped", original_dev), ("standard", pd.read_parquet(
                "results/experiments/final-optimization/standard-reference.parquet")), ("earlier_iot", earlier)):
            updates[name] = {"results": evaluations(frame, controls(len(frame), float(original_dev["target"].mean())))}
        for name in ("Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
            frame, _ = evaluation_reference(Path("data/raw")/name, name.split("-")[0])
            updates[name] = {"results": evaluations(frame, {
                **proposed(frame, frozen, args.models), **controls(len(frame), prevalence)})}
        raw = raw_replays(archived, frozen, args.models, args.capture)
        labels = {"CIC development": profiles(original_dev.loc[original_dev["group"].eq("CIC laboratory")]),
                  "IoT-23 development": profiles(training.loc[training["group"].ne("CIC laboratory")])}
        for (recording, target), rows in previous.groupby(["capture", "target"]):
            labels[f"{recording} ({'malicious' if target else 'benign'})"] = profiles(rows)
        analysis = {"features": labels, "calibration": calibration_transfer(training, oof, fresh, frozen, fresh_scores),
                    "development_prevalence": prevalence, "control_seed": SEED, "signatures": "disabled",
                    "raw_diagnostics": raw}
    result = {"schema": 1, "parent": archived["experiment"], "policy_sha256": archived["policy_sha256"],
              "cohorts": cohorts, "updates": updates, "models": meta, "frozen": frozen, "analysis": analysis,
              "trials": read(args.run / "trials.json")}
    write_json(args.archive / "DISCRIMINATION_EVALUATION.json", result)
    for name, item in cohorts["fresh_natural"]["results"].items():
        row = item["profiles"]["Balanced"]
        print(name, *(row[key] for key in ("tp", "fp", "tn", "fn", "balanced_accuracy", "mcc")), flush=True)


if __name__ == "__main__":
    main()
