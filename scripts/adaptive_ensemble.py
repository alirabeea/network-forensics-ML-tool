"""Select a versioned ML policy on development scores, then score reserved captures."""

import argparse
from hashlib import sha256
import io
from itertools import combinations
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.metrics import brier_score_loss
from threadpoolctl import threadpool_limits

from evaluate_discrimination import estimate, proposed, released
from evaluate_optimization import evaluation_reference, read, record
from prepare_raw_ml import bounded_bytes, checked_input, prepare
from train_discrimination import weights
from train_raw_ml import packet_counts, singleton
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.discrimination import capture_weights, development_point, baseline_scores
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.inference.ensemble import load_policy, score_policy, score_logit
from network_forensics.models.artifacts import load_model
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups

ROOT = Path("results/experiments/discrimination-expanded")
OUT = Path(".runtime/adaptive")
PAPER = Path("reports/paper")
RELEASE = Path("models/release")
RAW = "raw-pcap-v2"
METHODS = {
    "balanced_lr": "logistic_regression",
    "balanced_rf": "random_forest",
    "balanced_hgb": "hist_gradient_boosting",
}
SEED = 565
PROTOCOL = "Adaptive ensemble · grouped development"
POLICY = "Adaptive ensemble"
RARE_SUPPORT = 10


def fit_score_artifacts():
    return {alias: load_model(Path("models/research/capture-balanced") / (name + ".joblib"))
            for alias, name in METHODS.items()}


def branch(kind, inputs, scope="all", **parameters):
    return {"scope": scope, "method": kind, "inputs": list(inputs), **parameters}


def calibrated_design(train_x, train_y, sample_weight, test_x):
    """Learn probability mappings and a meta-model only from cross-fitted scores."""
    branches = {}
    for method in ("sigmoid", "isotonic"):
        calibrators = []
        for column in train_x.T:
            if method == "sigmoid":
                fit = LogisticRegression(C=1, random_state=SEED).fit(
                    score_logit(column).reshape(-1, 1), train_y, sample_weight=sample_weight)
                calibrator = {"method": method, "slope": float(fit.coef_[0, 0]), "intercept": float(fit.intercept_[0])}
            else:
                fit = IsotonicRegression(out_of_bounds="clip").fit(column, train_y, sample_weight=sample_weight)
                calibrator = {"method": method, "x": fit.X_thresholds_.tolist(), "y": fit.y_thresholds_.tolist()}
                if len(calibrator["x"]) < 2:
                    calibrator.update(x=[0.0, 1.0], y=calibrator["y"] * 2)
            calibrators.append(calibrator)
        inputs = ("balanced_rf", "balanced_hgb")
        branches[method] = branch("soft", inputs, weights=[0.5, 0.5], calibrators=calibrators)
    for c in (0.1, 1.0):
        fit = LogisticRegression(C=c, random_state=SEED).fit(
            score_logit(train_x), train_y, sample_weight=sample_weight)
        branches[f"stack C={c:g}"] = branch("linear", inputs, intercept=float(fit.intercept_[0]),
                                             coefficients=fit.coef_[0].tolist())
    values = dict(zip(inputs, test_x.T, strict=True))
    return branches, {name: score_policy({"branches": [item]}, values, np.zeros(len(test_x), dtype=bool))
                      for name, item in branches.items()}


def nested_scores(frame, splits, bundles, trials):
    """Outer validation groups are excluded even from inner component fits."""
    x = model_features(frame, RAW)
    y, groups = frame["target"].to_numpy(), frame["group"].to_numpy()
    aliases = ("balanced_rf", "balanced_hgb")
    frozen = read(ROOT / "frozen.json")["models"]
    kinds = {alias: next(row["parameters"]["weighting"] for row in trials
                        if row["id"] == frozen[METHODS[alias]]["trial"])
             for alias in aliases}
    with np.load(ROOT / "scores.npz") as archive:
        full_oof = np.column_stack([archive[METHODS[alias]] for alias in aliases])

    def infer(train, valid):
        capture = frame["capture"].to_numpy()[train]
        return np.column_stack([
            clone(bundles[alias][0]).fit(x.iloc[train], y[train],
                                       classifier__sample_weight=weights(y[train], capture, kinds[alias]))
            .predict_proba(x.iloc[valid])[:, 1]
            for alias in aliases
        ])

    predictions, times = {}, {}
    for fold, (train, valid) in enumerate(splits, start=1):
        started = perf_counter()
        inner = GroupKFold(3).split(x.iloc[train], y[train], groups=groups[train])
        inner_scores = np.empty((len(train), len(aliases)))
        for a, b in inner:
            inner_scores[b] = infer(train[a], train[b])
        # The archived outer component scores were already fitted on these exact training rows.
        outer_scores = full_oof[valid]
        sample_weight = capture_weights(y[train], frame["capture"].to_numpy()[train]) * len(train) / 2
        _, values = calibrated_design(inner_scores, y[train], sample_weight, outer_scores)
        for label, score in values.items():
            predictions.setdefault(label, np.full(len(frame), np.nan))[valid] = score
            times.setdefault(label, []).append(perf_counter() - started)
        print(f"Completed nested calibration fold {fold}/{len(splits)}", flush=True)
    sample_weight = capture_weights(y, frame["capture"]) * len(frame) / 2
    deployment, _ = calibrated_design(full_oof, y, sample_weight, full_oof[:1])
    return deployment, predictions, times


def select():
    started = perf_counter()
    OUT.mkdir(parents=True, exist_ok=True)
    frame = pd.read_parquet(ROOT / "development.parquet")
    y, capture = frame["target"].to_numpy(), frame["capture"].to_numpy()
    inputs = np.load(ROOT / "scores.npz")
    bundles = fit_score_artifacts()
    cutoffs = {alias: bundle[1]["threshold"] for alias, bundle in bundles.items()}
    artifacts = {alias: {"bundle": f"research/capture-balanced/{name}", "role": "decision", "kind": "flow",
                         "sha256": bundles[alias][1]["sha256"], "feature_schema": RAW, "threshold": cutoffs[alias]}
                 for alias, name in METHODS.items()}
    scores = {alias: inputs[model] for alias, model in METHODS.items()}
    lengths = packet_counts(frame).to_numpy()
    transport = frame["protocol"].to_numpy()
    single = lengths == 1
    splits = list(GroupKFold(5).split(frame, y, groups=frame["group"]))
    provenance = read(ROOT / "frozen.json")
    if any(sorted(frame.iloc[valid]["group"].unique()) != archive["validation_groups"]
           for (_, valid), archive in zip(splits, provenance["provenance"]["partition_sizes"], strict=True)):
        raise ValueError("Stored OOF folds do not match the recorded group membership.")
    entries, policies = [], {}
    archive_trials = read(ROOT / "trials.json")
    adapted, fitted, timings = nested_scores(frame, splits, bundles, archive_trials)
    evidence = {key: score_metrics(y, values, cutoffs[key]) for key, values in scores.items()}

    def evaluate(name, branches, *, supplied=None, fold_times=(), eligible=True):
        start = perf_counter()
        base = {"branches": branches}
        values = (score_policy(base, scores, single, protocol=transport, packets=lengths)
                  if supplied is None else supplied)
        validation = development_point(y, values, capture)
        cutoff = validation["threshold"]
        elapsed = perf_counter() - start
        registry = {key: artifacts[key] for item in branches for key in item["inputs"]}
        parameters = {
            "strategy": branches[0]["method"], "routing": "+".join(item["scope"] for item in branches),
            "components": "+".join(registry), "threshold": cutoff,
        }
        for key in registry:
            parameters[f"weight {key}"] = next((item["weights"][item["inputs"].index(key)]
                                                for item in branches if "weights" in item and key in item["inputs"]), None)
        kind = branches[0]["method"]
        if kind == "soft":
            parameters["calibrator"] = branches[0]["calibrators"][0]["method"]
        if kind == "linear":
            parameters["regularization"] = float(name.rsplit("=", 1)[1])
        record_point = {**validation, "metrics": validation["metrics"]}
        folds = [{"fold": index, "groups": sorted(frame.iloc[valid]["group"].unique()),
                  "validation": score_metrics(y[valid], values[valid], cutoff)}
                 for index, (_, valid) in enumerate(splits, 1)]
        row = {"id": name, "order": len(entries) + 1, "estimator": POLICY, "protocol": PROTOCOL, "seed": SEED, "schema": RAW,
               "status": "complete", "parameters": parameters, "validation": validation["metrics"],
               "selection": record_point, "folds": folds, "selected": False, "eligible": eligible,
               "inference_seconds": None, "elapsed_seconds": elapsed, "nested_fold_seconds": list(fold_times),
               "branches": branches, "decision_fingerprint": sha256(np.packbits(values >= cutoff)).hexdigest(),
               "component_hashes": {key: value["sha256"] for key, value in registry.items()}}
        if supplied is not None:
            row["capture_weighted_brier"] = float(brier_score_loss(y, values, sample_weight=capture_weights(y, capture)))
        entries.append(row)
        policies[name] = {"schema": 2, "version": "adaptive-1.0.0", "name": name,
                          "threshold": cutoff, "validation": validation["metrics"],
                          "branches": branches, "registry": registry}
        return values

    for key in METHODS:
        evaluate(key, [branch("raw", [key])], eligible=False)
    for size in (2, 3):
        for keys in combinations(METHODS, size):
            weight_sets = [[1 / size] * size]
            if size == 2:
                weight_sets += [[0.4, 0.6], [0.6, 0.4]]
            else:
                weight_sets += [[0.2, 0.4, 0.4], [0.2, 0.2, 0.6], [0.4, 0.2, 0.4]]
            for fusion_weights in weight_sets:
                evaluate("vote " + "/".join(keys) + " " + "/".join(f"{w:.3f}" for w in fusion_weights),
                         [branch("vote", keys, weights=fusion_weights, parameters=[[cutoffs[k]] for k in keys])])
    group_routes = [("singleton", "multi"), ("tcp", "udp")]
    for first, second in group_routes:
        for a, b in (("balanced_hgb", "balanced_rf"), ("balanced_rf", "balanced_hgb")):
            evaluate(f"route {first}:{a}/{second}:{b}",
                     [branch("raw", [a], scope=first), branch("raw", [b], scope=second)])
    for label, config in adapted.items():
        evaluate(label, [config], supplied=fitted[label], fold_times=timings[label])

    def rank(row):
        point, value = row["selection"], row["validation"]
        return (point["constraints_met"], point["capture_balanced_accuracy"], value["mcc"],
                value["f1"], -value["fpr"], value["recall"])

    entries.sort(key=rank, reverse=True)
    choice = next(row for row in entries if row["eligible"])
    for index, row in enumerate(entries, 1):
        row.update(rank=index, selected=row is choice)
    policy = policies[choice["id"]]
    # Retain the independently trained singleton and anomaly as optional evidence only.
    for key, relative, model_kind in (("packet_specialist", "singleton/hist_gradient_boosting", "singleton"),
                                       ("anomaly_ranker", "anomaly/isolation_forest", "anomaly")):
        meta = load_model(RELEASE / (relative + ".joblib"))[1]
        policy["registry"][key] = {"bundle": relative, "role": "support", "kind": model_kind,
                                   "threshold": meta["threshold"], "sha256": meta["sha256"],
                                   "feature_schema": meta["feature_schema"]}
    write_json(OUT / "ensemble-adaptive.json", policy)
    load_policy(OUT, filename="ensemble-adaptive.json")
    frozen = {"schema": 1, "selected": choice["id"], "policy_sha256": file_sha256(OUT / "ensemble-adaptive.json"),
              "dataset_sha256": file_sha256(ROOT / "development.parquet"), "scores_sha256": file_sha256(ROOT / "scores.npz"),
              "selection_rule": "Prefer ≤1% FPR and ≥95% recall. Rank by capture-balanced accuracy, MCC, then F1.",
              "promotion_rule": "Require ≤1% FPR, ≥95% recall, and no loss of recall versus release in families with ≥10 positives.",
              "groups": provenance["provenance"]["partition_sizes"],
              "capture_rows": frame.groupby("capture")["target"].agg(rows="size", malicious="sum").to_dict("index"),
              "protocol_target": frame.groupby(["protocol", "target"]).size().unstack(fill_value=0).to_dict("index"),
              "models": evidence, "trials": entries, "seconds": perf_counter() - started}
    write_json(OUT / "frozen.json", frozen)
    print("Frozen", policy["name"], policy["threshold"], choice["validation"], flush=True)



def inventory(policy):
    """Audit unique serialized models and preserve aliases when copies share a digest."""
    entries = {}
    release = load_policy(RELEASE)
    voters = {release["artifacts"][key] for item in release["branches"] for key in item["inputs"]}
    support = set(release["artifacts"].values()) - voters
    candidate = {item["sha256"]: item["role"] for item in policy["registry"].values()}
    fit_history = read(PAPER / "DATASET_EXPANSION.json")["fit_history"]
    for artifact in sorted(Path("models").rglob("*.joblib")):
        digest = file_sha256(artifact)
        metadata = read(artifact.with_suffix(".json"))
        if metadata["sha256"] != digest:
            raise ValueError(f"Artifact bytes differ from the sidecar for {artifact}.")
        dataset = metadata.get("dataset") or {}
        protocol = metadata["protocol"]
        experiment = {
            "standard": "Original CIC standard", "grouped": "Original CIC grouped",
            "raw-pcap": "Prior raw IoT-23", "anomaly": "Prior raw IoT-23",
            "optimized": "2026 optimization (grouped)", "optimized-anomaly": "2026 optimization (grouped)",
            "optimized-packet": "Prior raw and optimized packets", "singleton": "Prior raw and optimized packets",
            "mixed-pcap": "Prior mixed forest",
        }.get(protocol)
        if type(dataset.get("training")) is int:
            training_rows = dataset["training"]
        elif dataset.get("partition_sizes"):
            training_rows = sum(fold["validation"] for fold in dataset["partition_sizes"])
        else:
            name = ("Isolation Forest" if protocol in {"anomaly", "optimized-anomaly"} else
                    "Singleton HGB" if protocol in {"singleton", "optimized-packet"} else
                    {"random_forest": "Random Forest", "logistic_regression": "Logistic Regression",
                     "hist_gradient_boosting": "Histogram Gradient Boosting"}.get(metadata["model"]))
            training_rows = next((item["training"] for item in fit_history
                                  if item["experiment"] == experiment and item["model"] == name), None)
        role = "Release decision" if digest in voters else "Release supporting evidence" if digest in support else "Research"
        entry = entries.setdefault(digest, {
            "model": metadata["model"], "generation": protocol, "training_rows": training_rows,
            "feature_schema": metadata.get("feature_schema", "legacy"),
            "preprocessing_version": metadata["preprocessing_version"],
            "score_kind": metadata.get("score_kind", "supervised"),
            "threshold": metadata["threshold"], "published_validation": metadata["validation"],
            "capture_compatible": metadata["capture_compatible"],
            "training_provenance": dataset, "aliases": [], "role": role,
            "adaptive_role": candidate.get(digest),
        })
        entry["aliases"].append(str(artifact))
    return entries


def load_entries(frame, policy):
    archived = read(PAPER / "FINAL_EVALUATION.json")
    entries = released(frame, archived, RELEASE)
    entries.update(proposed(frame, read(ROOT / "frozen.json"), Path("models/research")))
    meta = policy["registry"]
    scores, elapsed = {}, 0.0
    for alias, item in meta.items():
        if item["role"] != "decision":
            continue
        name = METHODS[alias]
        label = {"logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
                 "hist_gradient_boosting": "Histogram Gradient Boosting"}[name]
        result = entries["Capture-balanced " + label]
        scores[alias] = result[0]
        elapsed += result[2]
    for name in METHODS.values():
        artifact = Path("models/research/expanded-cic") / (name + ".joblib")
        entries[f"Expanded CIC {name}"] = estimate(frame, artifact, {}, name)
    started = perf_counter()
    adaptive = score_policy(policy, scores, singleton(frame), protocol=frame["protocol"].to_numpy(),
                            packets=packet_counts(frame).to_numpy())
    entries[POLICY] = (adaptive, policy["threshold"], elapsed + perf_counter() - started)
    return entries


def summarize(frame, entries):
    target = frame["target"].to_numpy(int)
    results = {}
    for name, (scores, threshold, seconds) in entries.items():
        item = record(frame, scores, {"Balanced": {"threshold": threshold}}, seconds, calibrate=False)
        family = [value for value in item["by_attack"].values() if value["recall"] is not None]
        supported = [value["recall"] for value in family if value["malicious"] >= RARE_SUPPORT]
        good = [value["recall"] for value in item["by_capture"].values() if value["recall"] is not None]
        bad = [value["fpr"] for value in item["by_capture"].values() if value["fpr"] is not None]
        def mean(values):
            return float(np.mean(values)) if values else None
        item.update(macro_family_recall=mean([entry["recall"] for entry in family]),
                    worst_family_recall=min(supported, default=None),
                    minimum_worst_family_support=RARE_SUPPORT, capture_recall=mean(good), capture_fpr=mean(bad))
        item["capture_balanced_accuracy"] = (1 + mean(good) - mean(bad))/2 if good and bad else None
        item["by_protocol"] = {str(key): score_metrics(target[ix], scores[ix], threshold)
                               for key, ix in frame.groupby("protocol").indices.items()}
        results[name] = item
    return results


def coupling(frame, entries):
    names = [key for key in entries if key.startswith(("Capture-balanced", "Expanded CIC", "Prior "))
             and not key.endswith(("ranker", "classifier")) or key == POLICY]
    out = []
    target = frame["target"].to_numpy(int)
    family = frame["detail"].astype(str).to_numpy()
    protocol = frame["protocol"].astype(str).to_numpy()
    capture = frame["capture"].astype(str).to_numpy()
    length = np.where(singleton(frame), "singleton", np.where(packet_counts(frame).le(4), "short", "long"))
    strata = {"overall": np.repeat("all", len(frame)), "attack_family": family,
              "protocol": protocol, "capture": capture, "length": length}
    for left, right in combinations(names, 2):
        a, ta, _ = entries[left]
        b, tb, _ = entries[right]
        valid = np.isfinite(a) & np.isfinite(b)
        pa, pb = a >= ta, b >= tb
        for slice_type, groups in strata.items():
            for group in sorted(set(groups)):
                mask = valid & (groups == group)
                if slice_type == "attack_family":
                    mask &= target == 1
                if not mask.any():
                    continue
                y, aa, bb = target[mask].astype(bool), pa[mask], pb[mask]
                ea, eb = aa != y, bb != y
                out.append({"left": left, "right": right, "slice": slice_type, "group": group, "covered": int(mask.sum()),
                            "agreement": float((aa == bb).mean()), "disagreement": int((aa != bb).sum()),
                            "shared_tp": int((aa & bb & y).sum()), "shared_fp": int((aa & bb & ~y).sum()),
                            "shared_fn": int((~aa & ~bb & y).sum()),
                            "left_unique_tp": int((aa & ~bb & y).sum()), "right_unique_tp": int((bb & ~aa & y).sum()),
                            "left_unique_fp": int((aa & ~bb & ~y).sum()), "right_unique_fp": int((bb & ~aa & ~y).sum()),
                            "error_correlation": float(np.corrcoef(ea, eb)[0, 1]) if ea.any() and not ea.all()
                                                 and eb.any() and not eb.all() else None})
    return out


def diagnostic_replays(policy):
    paths = [Path.home() / "Downloads" / "slammer.pcap", Path.home() / "Downloads" / "set6.pcap",
             *Path("data/raw").glob("Monday-bounded.pcapng"), *Path("data/raw").glob("Tuesday*-bounded.pcapng"),
             Path("data/raw/wireshark-http.pcap"), Path("data/raw/tcpdump-dns-udp.pcap"),
             Path(".runtime/verification/ordinary-udp-1434.pcap")]
    summaries = {}
    for path in paths:
        if not path.exists():
            summaries[path.name] = {"unavailable": True}
            continue
        if path.name.startswith(("Monday", "Tuesday")):
            frame, provenance = evaluation_reference(path, path.name.split("-")[0])
        else:
            with path.open("rb") as source:
                extracted = PcapExtractor().extract(source, enriched=True)
            frame, provenance = extracted.flows, {"sha256": extracted.capture_sha256}
        if frame.empty:
            continue
        scores = load_entries(frame, policy)
        evidence = {}
        local = frame.copy()
        for name, (values, cutoff, seconds) in scores.items():
            flags = values >= cutoff
            evidence[name] = {"flagged": int(flags.sum()), "covered": int(np.isfinite(values).sum()),
                              "threshold": cutoff, "seconds": seconds,
                              "score_min": float(np.nanmin(values)) if np.isfinite(values).any() else None,
                              "score_max": float(np.nanmax(values)) if np.isfinite(values).any() else None}
            if "target" in frame:
                evidence[name]["metrics"] = score_metrics(frame["target"].to_numpy(), values, cutoff)
            local[name + " score"] = values
            local[name + " flagged"] = pd.Series(flags).where(np.isfinite(values))
        local.to_parquet(OUT / (path.stem + "-per-flow.parquet"), index=False)
        summaries[path.name] = {"flows": len(frame), "provenance": provenance, "results": evidence}
    return summaries


def evaluate_independent():
    frozen = read(OUT / "frozen.json")
    if file_sha256(OUT / "ensemble-adaptive.json") != frozen["policy_sha256"]:
        raise ValueError("The reserved cohort must be scored with the frozen policy.")
    policy = load_policy(OUT, filename="ensemble-adaptive.json")
    source = Path("data/processed/adaptive-independent")
    malicious = pd.read_parquet(source / "cohort.parquet")
    provenance = read(source / "sources.json")
    controls = read(Path(".runtime/adaptive-benign-inputs.json"))
    parts = [malicious]
    use = Path("data/raw/adaptive-independent")
    for control in controls:
        path = use / (control["capture"] + ".pcap")
        if file_sha256(path) != control["sha256"]:
            raise ValueError("Benign capture hash changed.")
        bounded = bounded_bytes(path, partial=control["bytes"] == control["prefix_limit"])
        data = PcapExtractor().extract(io.BytesIO(bounded), enriched=True)
        control.update(packet_prefix_sha256=data.capture_sha256, analyzed_packets=data.stats.packets,
                       analyzed_bytes=len(bounded), analyzed_flows=len(data.flows),
                       ground_truth="Publisher-designated normal scenario. Individual flows were not separately adjudicated.")
        parts.append(data.flows.assign(capture=control["capture"], group=control["capture"], detail="Benign", target=0))
    frame = pd.concat(parts, ignore_index=True)
    if len({item["prefix_sha256"] for item in provenance} | {item["packet_prefix_sha256"] for item in controls}) != len(parts):
        raise ValueError("Independent packet prefixes overlap.")
    fingerprints = feature_groups(model_features(frame, RAW))[0]
    dev = pd.read_parquet(ROOT / "development.parquet")
    overlap = np.isin(fingerprints, feature_groups(model_features(dev, RAW))[0])
    # Keep capture-native rates and provide a strict exact-vector sensitivity check.
    comparison = load_entries(frame, policy)
    prevalence = float(dev["target"].mean())
    comparison.update({name: (values, .5, None) for name, values in baseline_scores(len(frame), prevalence, SEED).items()})
    summary = summarize(frame, comparison)
    strict = {key: score_metrics(frame.loc[~overlap, "target"].to_numpy(), values[~overlap], cutoff)
              for key, (values, cutoff, _) in comparison.items()}
    history_path = Path("data/processed/discrimination-clean-test/cohort.parquet")
    historical = pd.read_parquet(history_path)
    historical.pop("split")
    comparisons = load_entries(historical, policy)
    seen = summarize(historical, comparisons)
    production = read(PAPER / "FINAL_EVALUATION.json")["recommended"]
    candidate, benchmark = (summary[key]["profiles"]["Balanced"] for key in (POLICY, production))
    family = summary[POLICY]["by_attack"]
    prior = summary[production]["by_attack"]
    rare_preserved = all(value["recall"] >= prior[name]["recall"] for name, value in family.items()
                         if value["malicious"] >= RARE_SUPPORT)
    passes = candidate["fpr"] <= .01 and candidate["recall"] >= .95 and rare_preserved

    deployment = ("Candidate passed the promotion gate and remains pending deployment" if passes else
                  "Release retained after the candidate failed the promotion gate")
    result = {"schema": 1, "deployment": deployment,
              "frozen": {key: value for key, value in frozen.items() if key != "trials"},
              "selected_policy": policy, "independent": {
                  "rows": len(frame), "classes": frame["target"].value_counts().to_dict(),
                  "sources": provenance + controls, "results": summary,
                  "raw_schema_overlap_rows": int(overlap.sum()), "after_removing_exact_development_vectors": strict,
                  "promotion_gate_met": passes, "supported_family_recall_preserved": rare_preserved,
                  "qualification": "Natural prefix counts. IoT-23 labels were matched to flows. Normal scenarios use capture-level labels."},
              "historical": {"rows": len(historical), "results": seen, "release_name": production,
                             "complementarity": coupling(historical, comparisons)},
              "diagnostics": diagnostic_replays(policy), "inventory": inventory(policy)}
    write_json(OUT / "results.json", result)
    print("Independent rows", len(frame), "deployment gate", passes, flush=True)
    print("Release", benchmark, flush=True)
    print("Candidate", candidate, flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "select", "evaluate"))
    parser.add_argument("--download", action="store_true", help="Retrieve pinned evaluation inputs for prepare.")
    args = parser.parse_args()
    with threadpool_limits(limits=2):
        if args.action == "prepare":
            source = Path("data/raw/adaptive-independent")
            prepare(argparse.Namespace(manifest=Path("configs/adaptive-independent.json"), source=source,
                                       output=Path("data/processed/adaptive-independent"), download=args.download,
                                       split="test", complete=False))
            controls = Path("configs/adaptive-benign.json")
            for control in read(controls):
                checked_input(source / (control["capture"] + ".pcap"), control["url"], control["sha256"],
                              args.download, prefix_limit=control["prefix_limit"])
            Path(".runtime/adaptive-benign-inputs.json").write_bytes(controls.read_bytes())
        elif args.action == "select":
            select()
        else:
            evaluate_independent()


if __name__ == "__main__":
    main()
