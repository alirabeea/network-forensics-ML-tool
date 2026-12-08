"""Publish comparable frozen results for the full CIC and expanded raw studies."""

import argparse
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from evaluate_discrimination import ENSEMBLE, capture_report, controls, evaluations, proposed, raw_replays, released, slice_data
from evaluate_optimization import ALIASES, evaluation_reference, frozen_score, read, record
from train_expanded_cic import MODELS, NAMES, OUTPUT
from train_discrimination import FEATURE_SETS
from train_raw_ml import packet_counts
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.discrimination import balanced_sample
from network_forensics.extraction.schema import FEATURES
from network_forensics.models.artifacts import load_model
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups

ARCHIVE = Path("reports/paper")
RELEASE = Path("models/release")
RAW_OUTPUT = Path("results/experiments/discrimination-expanded")
RAW_MODELS = Path("models/discrimination-expanded")
NEW = {key: "Expanded CIC " + label for key, label in zip(NAMES, (ALIASES["lr"], ALIASES["forest"], ALIASES["boost"]), strict=True)}


def expanded_scores(frame, directory, frozen):
    scores = {}
    for model, info in frozen["models"].items():
        filename = directory / "expanded-cic" / (model + ".joblib")
        pipeline, metadata = load_model(filename)
        if metadata["sha256"] != info["sha256"]:
            raise ValueError(f"Expanded artifact changed after freeze: {model}.")
        values, seconds = frozen_score(frame, (pipeline, metadata), model)
        scores[NEW[model]] = values, info["threshold"], seconds
    return scores


def old_cic(frame):
    output = {}
    for model, label in NEW.items():
        values, cutoff, duration = get_cic(frame, RELEASE / "grouped" / (model + ".joblib"), model)
        output[label.replace("Expanded CIC", "CIC")] = values, cutoff, duration
    return output


def get_cic(frame, path, model):
    pipeline, metadata = load_model(path)
    score, seconds = frozen_score(frame, (pipeline, metadata), model)
    return score, metadata["threshold"], seconds


def cic_view(frame, entries, label, provenance):
    frame = frame.assign(detail=frame["attack"], capture=frame["capture_file"])
    result = evaluations(frame, entries)
    y = frame["target"]
    return {"label": label, "protocol": "CIC 80/20 · rounded-feature groups", "rows": len(frame),
            "classes": {str(value): int(count) for value, count in y.value_counts().items()},
            "results": result, "provenance": provenance, "audit": {
                "rows": len(frame), "duplicates": int(frame["near"].duplicated().sum()),
                "classes": y.value_counts().to_dict(), "families": frame.loc[y.eq(1), "attack"].value_counts().to_dict(),
                "protocol": pd.crosstab(frame["protocol"], y).to_dict(),
                "packet_sizes": {name: y.loc[mask].value_counts().to_dict()
                                 for name, mask in (("Singleton", packet_counts(frame).eq(1)),
                                                    ("2 to 4", packet_counts(frame).between(2, 4)),
                                                    ("5 or more", packet_counts(frame).ge(5)))},
                "feature_coverage": frame.loc[:, FEATURES].notna().mean().to_dict(),
                "groups": frame.groupby("day")["target"].agg(["size", "sum"]).reset_index().to_dict("records"),
            }}


def historical_sizes():
    baseline = read(ARCHIVE / "EXPERIMENT_EVIDENCE.json")["study"]["protocols"]
    raw = read(ARCHIVE / "RAW_ML_EVIDENCE.json")
    optimized = read(ARCHIVE / "FINAL_EVALUATION.json")
    grouped = optimized["cohorts"]["grouped"]
    correction = read(ARCHIVE / "GENERALIZATION_CORRECTION.json")
    prior = read(ARCHIVE / "ENSEMBLE_EVIDENCE.json")
    rows = []
    for protocol, names in (("standard", NEW), ("grouped", NEW)):
        rows.extend({"experiment": f"Original CIC {protocol}", "model": label.replace("Expanded CIC ", ""),
                     "training": baseline[protocol]["train"], "validation": None, "test": baseline[protocol]["test"],
                     "basis": "Archived split and refit"} for label in names.values())
    for name in NEW.values():
        rows.append({"experiment": "Prior raw IoT-23", "model": name.replace("Expanded CIC ", ""),
                     "training": raw["development_rows"], "validation": raw["development_rows"], "test": raw["holdout_rows"],
                     "basis": "All development rows in refit"})
        rows.append({"experiment": "2026 optimization (grouped)", "model": name.replace("Expanded CIC ", ""),
                     "training": grouped["rows"], "validation": grouped["rows"], "test": None,
                     "basis": "Development pool and refit"})
    rows.extend([
        {"experiment": "Prior mixed forest", "model": "Random Forest", "training": prior["development_rows"],
         "validation": prior["development_rows"], "test": None, "basis": "Prior raw development plus verified Wednesday pairs"},
        {"experiment": "Prior raw IoT-23", "model": "Isolation Forest", "training": raw["development_class_counts"]["0"],
         "validation": raw["development_rows"], "test": None, "basis": "Benign-only fit"},
        {"experiment": "2026 optimization (grouped)", "model": "Isolation Forest",
         "training": grouped["classes"]["0"], "validation": grouped["rows"], "test": None, "basis": "Benign-only fit"},
        {"experiment": "Prior raw and optimized packets", "model": "Singleton HGB", "training": 18303,
         "validation": 18303, "test": None, "basis": "Singleton-only fit from the recorded support"},
        {"experiment": "Capture correction pilot", "model": correction["candidate"], "training": correction["development"]["rows"],
         "validation": correction["development"]["rows"], "test": None,
         "basis": "Archived full refit after capture-group selection"},
    ])
    return rows


def load_fresh(path, old_capture_hashes):
    source = read(path.with_name("sources.json"))
    if any(entry["prefix_sha256"] in old_capture_hashes for entry in source):
        raise ValueError("Independent data contain a packet-identical previously used capture.")
    frame = pd.read_parquet(path)
    if not frame["split"].eq("test").all() or frame["target"].nunique() != 2:
        raise ValueError("Independent evidence requires the predeclared test recordings and both labels.")
    return frame, source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fresh", type=Path, default=Path("data/processed/discrimination-clean-test/cohort.parquet"))
    parser.add_argument("--run", type=Path, default=OUTPUT)
    parser.add_argument("--models", type=Path, default=MODELS)
    parser.add_argument("--raw-run", type=Path, default=RAW_OUTPUT)
    parser.add_argument("--raw-models", type=Path, default=RAW_MODELS)
    parser.add_argument("--output", type=Path, default=ARCHIVE)
    args = parser.parse_args()
    archived = read(ARCHIVE / "FINAL_EVALUATION.json")
    package = read(args.run / "frozen.json")
    raw = read(args.raw_run / "frozen.json")
    integrity = read(args.run / "integrity.json")
    fresh, sources = load_fresh(args.fresh, {entry["prefix_sha256"] for file in (
        "data/processed/raw-ml/sources.json", "data/processed/discrimination-dev/sources.json",
        "data/processed/optimization-independent/sources.json", "data/processed/ensemble-independent/sources.json")
        for entry in read(Path(file))})
    prevalence = package["matrix"]["training_classes"]["1"] / package["matrix"]["training"]
    historical = historical_sizes()
    summary = read(Path("data/processed/cic2017-expanded/expanded.json"))
    source_model_data = read(Path("data/processed/discrimination-dev/sources.json"))
    source_model_data = [*read(Path("data/processed/raw-ml/sources.json")), *source_model_data]
    test = pd.read_parquet(args.run / "test.parquet")
    models = {name: {"artifact": info["sha256"], "schema": "legacy", "role": "Expanded CIC research"} for key, info in package["models"].items() for name in [NEW[key]]}
    raw_model_names = {"logistic_regression": "Capture-balanced Logistic Regression",
                       "hist_gradient_boosting": "Capture-balanced Histogram Gradient Boosting",
                       "random_forest": "Capture-balanced Random Forest"}
    models.update({raw_model_names[model]: {"artifact": info["sha256"], "schema": "raw-pcap-v2", "role": "Expanded raw research"}
                   for model, info in raw["models"].items()})
    models[ENSEMBLE] = {"artifact": file_sha256(args.raw_run / "frozen.json"), "schema": "raw-pcap-v2", "role": "Expanded raw research"}
    for model in controls(0, prevalence):
        models[model] = {"artifact": None, "schema": None, "role": "No-skill baseline"}
    with threadpool_limits(limits=3):
        started = perf_counter()
        fresh_scores = {**released(fresh, archived, RELEASE), **expanded_scores(fresh, args.models, package),
                        **proposed(fresh, raw, args.raw_models), **controls(len(fresh), prevalence)}
        cohorts = {"expansion_fresh": capture_report(fresh, fresh_scores, "Verified fresh IoT-23v2 recordings",
                                                    "Independent capture holdout · original prevalence",
                                                    {"sources": sources, "raw_policy_sha256": models[ENSEMBLE]["artifact"]})}
        fit_data = pd.read_parquet(args.raw_run / "development.parquet")
        fresh_features = model_features(fresh, "raw-pcap-v2")
        fit_features = model_features(fit_data, "raw-pcap-v2")
        schemas = {tuple(FEATURE_SETS[item["features"]]) for item in raw["models"].values()}
        overlap = np.zeros(len(fresh), dtype=bool)
        for fields in schemas:
            key = list(fields)
            overlap |= np.isin(feature_groups(fresh_features[key])[1], feature_groups(fit_features[key])[1])
        clean, clean_comparison = slice_data(fresh, fresh_scores, np.flatnonzero(~overlap))
        cohorts["expansion_fresh"]["provenance"]["rounded_raw_fit_overlap"] = int(overlap.sum())
        if len(clean):
            cohorts["expansion_fresh_unique"] = capture_report(clean, clean_comparison, "Verified IoT-23v2 without raw model overlap",
                                                               "Capture holdout · shared raw feature vectors excluded",
                                                               {"excluded_rounded_raw_fit_rows": int(overlap.sum())})
        index = balanced_sample(fresh["target"], 565)
        balanced, comparison = slice_data(fresh, fresh_scores, index)
        cohorts["expansion_fresh_balanced"] = capture_report(balanced, comparison, "Verified IoT-23v2 balanced diagnostic",
                                                             "Equal class subset · same frozen predictions",
                                                             {"seed": 565, "natural_rows": len(fresh)})
        print("Fresh evidence evaluated in", round(perf_counter()-started, 2), "seconds", flush=True)
        cic_scores = {**old_cic(test), **expanded_scores(test, args.models, package), **controls(len(test), prevalence)}
        cohorts["expanded_cic_holdout"] = cic_view(test, cic_scores, "Expanded CIC-IDS2017 held-out rows", package["matrix"])
        old_prepared = pd.read_parquet("data/processed/cic2017-course/flows.parquet", columns=list(FEATURES))
        old_split = pd.read_csv("results/experiments/course/grouped/split.csv")
        old_fits = old_split.loc[old_split["partition"].eq("training"), "prepared_row"].to_numpy()
        previous_hashes = feature_groups(old_prepared.iloc[old_fits])[1]
        keep = np.flatnonzero(~np.isin(test["near"], previous_hashes))
        independent_cic, independent_scores = slice_data(test, cic_scores, keep)
        cohorts["expanded_cic_common"] = cic_view(independent_cic, independent_scores, "CIC held-out rows common to archived and expanded comparison",
                                                  {**package["matrix"], "archived_training_near_rows_removed": len(test)-len(keep)})
        for name in ("Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
            frame, source = evaluation_reference(Path("data/raw") / name, name.split("-")[0])
            scores = {**released(frame, archived, RELEASE), **expanded_scores(frame, args.models, package),
                      **proposed(frame, raw, args.raw_models), **controls(len(frame), prevalence)}
            cohorts["expansion_" + name] = capture_report(frame, scores, name, "Previously inspected CIC diagnostic", source)
        replays = raw_replays(archived, raw, args.raw_models,
                              [Path.home()/"Downloads"/"slammer.pcap", Path.home()/"Downloads"/"set6.pcap"],
                              extra=lambda frame: expanded_scores(frame, args.models, package))
    data = {"schema": 1, "parent": archived["experiment"], "policy_sha256": archived["policy_sha256"], "models": models,
            "cohorts": cohorts, "learning": package["learning"], "cic": summary, "cic_fit": package["matrix"],
            "cic_models": package["models"], "trials": package["trials"], "raw": raw, "raw_sources": source_model_data,
            "raw_trials": read(args.raw_run / "trials.json"), "fit_history": historical,
            "integrity": integrity, "raw_replays": replays, "signatures_enabled": False}
    destination = args.output / "DATASET_EXPANSION.json"
    temporary = destination.with_suffix(".tmp")
    write_json(temporary, data)
    temporary.replace(destination)
    for key in ("expansion_fresh", "expansion_fresh_balanced", "expanded_cic_common"):
        for name, entry in cohorts[key]["results"].items():
            if name in (archived["recommended"], ENSEMBLE, "Always malicious", *NEW.values()):
                metric = entry["profiles"]["Balanced"]
                print(key, name, *(metric[column] for column in ("tp", "fp", "tn", "fn", "balanced_accuracy", "mcc")), flush=True)


if __name__ == "__main__":
    main()
