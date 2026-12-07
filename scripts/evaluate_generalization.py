"""Replay frozen bundles and test grouped development candidates without signatures."""

import argparse
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, RobustScaler
from threadpoolctl import threadpool_limits

from evaluate_optimization import agreement, evaluation_reference, frozen_score, record, cohort
from train_raw_ml import development_sample, fingerprint, singleton
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.extraction.schema import CONTEXT_FEATURES, FEATURES, PACKET_FEATURES
from network_forensics.inference.ensemble import load_policy, policy_components, score_policy
from network_forensics.models.artifacts import load_model, predict_scores
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups

RELEASE = Path("models/release")
RAW = "raw-pcap-v2"
FPR_TARGET = .01
RECALL_TARGET = .80
OLD = "Prior weighted ensemble"
OPTIMIZED = "Optimized ensemble"
CANDIDATE = "Grouped generalization candidate"


def policy_bundles(filename):
    policy = load_policy(RELEASE, filename=filename)
    bundles = {key: load_model(RELEASE / (path + ".joblib")) for key, path in policy_components(policy).items()}
    if any(meta["sha256"] != policy["artifacts"][key] for key, (_, meta) in bundles.items()):
        raise ValueError("The frozen policy and model digests differ.")
    return policy, bundles


def operating_point(y, scores):
    fpr, recall, thresholds = roc_curve(y, scores, drop_intermediate=False)
    negatives, positives = np.bincount(y)
    tp, fp = recall * positives, fpr * negatives
    denominator = np.sqrt((tp + fp) * positives * negatives * (len(y) - tp - fp))
    mcc = np.divide(tp * negatives - fp * positives, denominator, out=np.zeros_like(tp), where=denominator > 0)
    balanced = (recall + 1 - fpr) / 2
    feasible = (fpr <= FPR_TARGET) & (recall >= RECALL_TARGET)
    finite = np.isfinite(thresholds)
    candidates = np.flatnonzero(feasible if feasible.any() else finite)
    order = np.lexsort((fpr[candidates], -mcc[candidates], -balanced[candidates]))
    return float(thresholds[candidates[order[0]]]), bool(feasible.any())


def fit_development(frame, experiment_ids):
    data = model_features(frame, RAW)
    columns = {
        "all": list(data.columns),
        "no_context": data.columns.difference(CONTEXT_FEATURES, sort=False).tolist(),
        "flow_only": list(FEATURES),
        "packet_only": list(PACKET_FEATURES),
    }
    y = frame["target"].to_numpy()
    captures = frame["capture"].to_numpy()
    groups = frame["group"].to_numpy()
    trials, candidates = [], []
    for feature_set, names in columns.items():
        x = data[names]
        hashes = feature_groups(x)[1]
        for estimator in ("logistic", "boost"):
            for weighting in ("none", "capture-class"):
                def fit(indices, x=x, estimator=estimator, weighting=weighting):
                    if estimator == "logistic":
                        classifier = LogisticRegression(C=.1, max_iter=500)
                        model = make_pipeline(SimpleImputer(strategy="median", keep_empty_features=True),
                                              FunctionTransformer(np.log1p), RobustScaler(), classifier)
                    else:
                        classifier = HistGradientBoostingClassifier(max_iter=100, max_leaf_nodes=15,
                                                                     l2_regularization=2, early_stopping=False,
                                                                     random_state=565)
                        model = make_pipeline(classifier)
                    options = {}
                    if weighting == "capture-class":
                        strata = pd.DataFrame({"capture": captures[indices], "target": y[indices]})
                        weights = 1 / strata.groupby(["capture", "target"])["target"].transform("size")
                        options = {model.steps[-1][0] + "__sample_weight": weights / weights.mean()}
                    return model.fit(x.iloc[indices], y[indices], **options)

                out = np.full(len(y), np.nan)
                folds, fit_seconds, predict_seconds = [], 0., 0.
                trial = {
                    "id": f"generalization-{feature_set}-{estimator}-{weighting}",
                    "experiment_id": experiment_ids["experiment"], "model_version": "grouped-log-ablation-v1",
                    "dataset_id": "IoT-23 capture-group development", "status": "complete",
                    "protocol": "generalization", "model": estimator, "estimator": estimator.title(),
                    "order": len(trials) + 1, "selected": False,
                    "parameters": {"features": feature_set, "weighting": weighting},
                }
                trials.append(trial)
                for group in sorted(set(groups)):
                    valid = np.flatnonzero(groups == group)
                    train = np.flatnonzero((groups != group) & ~np.isin(hashes, hashes[valid]))
                    if np.unique(y[train]).size < 2:
                        trial.update(status="failed", reason=f"Group {group} leaves fewer than two fitting classes.")
                        break
                    start = perf_counter()
                    model = fit(train)
                    fit_seconds += perf_counter() - start
                    start = perf_counter()
                    out[valid] = predict_scores(model, x.iloc[valid])
                    predict_seconds += perf_counter() - start
                    folds.append((group, valid))
                if trial["status"] != "complete":
                    continue
                threshold, met = operating_point(y, out)
                validation = score_metrics(y, out, threshold)
                trial.update(validation=validation, constraint_met=met, training_seconds=fit_seconds,
                             inference_seconds=predict_seconds,
                             capture_group_metrics={group: score_metrics(y[index], out[index], threshold)
                                                    for group, index in folds})
                candidates.append((met, validation["balanced_accuracy"], validation["mcc"], -validation["fpr"], trial, fit, names))
    if not candidates:
        return trials, None

    candidates.sort(key=lambda trial: trial[:4], reverse=True)
    ranks = {}
    for _, _, _, _, trial, _, _ in candidates:
        ranks[trial["model"]] = ranks.get(trial["model"], 0) + 1
        trial["rank"] = ranks[trial["model"]]
        trial["selected"] = trial["rank"] == 1
    _, _, _, _, winner, fit, names = candidates[0]
    return trials, (winner, fit(np.arange(len(y))), names)


def diagnostic_scores(frame, policies, candidate):
    results, raw = {}, {}
    for name, (policy, bundles) in policies.items():
        scored = {key: frozen_score(frame, bundle, key) for key, bundle in bundles.items()}
        scores = {key: value for key, (value, _) in scored.items()}
        start = perf_counter()
        output = score_policy(policy, scores, singleton(frame))
        required = {key for branch in policy["branches"] for key in branch["inputs"]}
        elapsed = perf_counter() - start + sum(scored[key][1] for key in required)
        results[name] = record(frame, output, {"Balanced": {"threshold": policy["threshold"]}}, elapsed,
                               calibrate=False)
        raw[name] = output
    if candidate:
        trial, model, columns = candidate
        start = perf_counter()
        scores = predict_scores(model, model_features(frame, RAW)[columns])
        results[CANDIDATE] = record(frame, scores, {"Balanced": trial["validation"]}, perf_counter() - start)
        raw[CANDIDATE] = scores
    return results, raw


def exact_score_summary(frame, scores):
    y = frame["target"].to_numpy()
    fpr, recall, _ = roc_curve(y, scores, drop_intermediate=False)
    result = {"best_recall_at_1pct_fpr": float(max(recall[fpr <= FPR_TARGET])), "by_label": {}}
    table = pd.crosstab(scores, frame["target"])
    for label in (0, 1):
        values = scores[y == label]
        unique, counts = np.unique(values, return_counts=True)
        top = np.argsort(-counts, kind="stable")[:10]
        result["by_label"][str(label)] = {
            "unique_scores": len(unique),
            "top_score_counts": [{"score": float(unique[i]), "count": int(counts[i])} for i in top],
        }
    result["identical_score_overlap"] = int(table.min(axis=1).sum())
    return result


def feature_summary(frame):
    return {
        f"{capture} / {int(label)}": {
            name: {"available": int(column.notna().sum()),
                   "p10_p50_p90": column.quantile([.1, .5, .9]).where(lambda value: value.notna(), None)
                   .astype(object).replace({np.nan: None}).tolist()}
            for name, column in model_features(group, RAW).items()
        }
        for (capture, label), group in frame.groupby(["capture", "target"])
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--diagnostic", type=Path,
                        default=Path("data/processed/optimization-independent/cohort.parquet"))
    parser.add_argument("--development", type=Path, nargs="*", default=[])
    parser.add_argument("--fresh", type=Path)
    parser.add_argument("--cic", type=Path)
    parser.add_argument("--samples", type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/paper/GENERALIZATION_CORRECTION.json"))
    args = parser.parse_args()
    historical = json.loads(Path("reports/paper/FINAL_EVALUATION.json").read_text())
    policies = {OLD: policy_bundles("ensemble.json"), OPTIMIZED: policy_bundles("ensemble-optimized.json")}
    payload = {"experiment": historical["experiment"], "signatures_enabled": False,
               "constraints": {"max_fpr": FPR_TARGET, "min_recall": RECALL_TARGET},
               "cohorts": {}, "trials": [], "models": {}, "provenance": {}, "sample_replays": {}}
    with threadpool_limits(limits=2):
        candidate, dev = None, None
        if args.development:
            original = pd.concat([pd.read_parquet(path) for path in args.development], ignore_index=True)
            _, dev = development_sample(original)
            payload["development"] = audit_source(dev)
            payload["provenance"]["development"] = {str(path): file_sha256(path) for path in args.development}
            payload["trials"], candidate = fit_development(dev, payload)
            if candidate:
                payload["candidate"] = candidate[0]["id"]
                payload["models"][CANDIDATE] = {"artifact": None, "role": "Research candidate", "schema": RAW}
        inputs = [("diagnostic_rerun", "Kenjiro + Somfy (IoT-23v2)", "Previously inspected diagnostic rerun",
                   pd.read_parquet(args.diagnostic))]
        payload["provenance"]["diagnostic_rerun"] = json.loads(args.diagnostic.with_name("sources.json").read_text())
        if args.fresh:
            fresh = pd.read_parquet(args.fresh)
            fresh = fresh.loc[fresh["split"].eq("test")].reset_index(drop=True)
            inputs.append(("fresh_capture", "Capture 17 + Somfy 7-1 (IoT-23v2)", "New capture recordings", fresh))
            payload["provenance"]["fresh_capture"] = [
                row for row in json.loads(args.fresh.with_name("sources.json").read_text()) if row["split"] == "test"]
        if args.cic:
            for day in ("Monday", "Tuesday", "Tuesday-late"):
                frame, provenance = evaluation_reference(args.cic / f"{day}-bounded.pcapng", day.split("-")[0],
                                                         dataset=args.cic / "GeneratedLabelledFlows.zip")
                inputs.append((f"rerun_{day}", f"CIC-IDS2017 {day}", "Previously inspected cross-dataset replay", frame))
                payload["provenance"][f"rerun_{day}"] = provenance
        for key, label, protocol, frame in inputs:
            if dev is not None and set(frame["group"]) & set(dev["group"]):
                raise ValueError("Development and evaluation capture groups overlap.")
            results, scores = diagnostic_scores(frame, policies, candidate)
            if key == "diagnostic_rerun":
                for name in policies:
                    expected = historical["cohorts"]["independent"]["results"][name]["profiles"]["Balanced"]
                    actual = results[name]["profiles"]["Balanced"]
                    if any(expected[count] != actual[count] for count in ("tp", "fp", "tn", "fn")):
                        raise ValueError("The pinned IoT diagnostic replay differs from the archived cohort.")
            provenance = payload["provenance"][key]
            payload["cohorts"][key] = cohort(frame, label, protocol, results, provenance)
            hashes = feature_groups(model_features(frame, RAW))[1]
            label_counts = pd.crosstab(hashes, frame["target"])
            mixed = label_counts.loc[(label_counts > 0).all(axis=1)] if frame["target"].nunique() == 2 else label_counts.iloc[:0]
            details = {"rounded_feature_vectors": len(label_counts),
                       "mixed_label_vectors": len(mixed), "rows_in_mixed_vectors": int(mixed.to_numpy().sum()),
                       "agreement": [item for item in agreement(scores, results) if item["first"] != item["second"]],
                       "feature_quantiles": feature_summary(frame)}
            if frame["target"].nunique() == 2:
                details["exact_scores"] = {name: exact_score_summary(frame, score) for name, score in scores.items()}
            if dev is not None:
                details["rounded_model_feature_overlap_rows"] = int(np.isin(fingerprint(frame), fingerprint(dev)).sum())
            payload["cohorts"][key]["measured_details"] = details
            print(key, len(frame), flush=True)
        if args.samples:
            archived = {entry["filename"]: entry["capture_sha256"] for entry in
                        json.loads(Path("reports/paper/FINAL_REPLAYS.json").read_text())["diagnostics"]
                        if "capture_sha256" in entry}
            for name in ("slammer.pcap", "set6.pcap"):
                path = args.samples / name
                checksum = file_sha256(path)
                if checksum != archived.get(name):
                    raise ValueError(f"{name} differs from the archived diagnostic.")
                with path.open("rb") as source:
                    frame = PcapExtractor().extract(source, enriched=True).flows
                result = {}
                for label, (policy, bundles) in policies.items():
                    scores = {key: frozen_score(frame, bundle, key)[0] for key, bundle in bundles.items()}
                    fused = score_policy(policy, scores, singleton(frame))
                    result[label] = {"flagged": int((fused >= policy["threshold"]).sum()),
                                     "threshold": policy["threshold"], "scores": fused.tolist()}
                if candidate:
                    trial, model, columns = candidate
                    values = predict_scores(model, model_features(frame, RAW)[columns])
                    threshold = trial["validation"]["threshold"]
                    result[CANDIDATE] = {"flagged": int((values >= threshold).sum()),
                                         "threshold": threshold, "scores": values.tolist()}
                payload["sample_replays"][name] = {"sha256": checksum, "flows": len(frame), "results": result}
    write_json(args.output, payload)


def audit_source(frame):
    return {
        "rows": len(frame),
        "by_capture": frame.groupby(["capture", "target"]).size().unstack(fill_value=0).to_dict(),
        "feature_quantiles": feature_summary(frame),
    }


if __name__ == "__main__":
    main()
