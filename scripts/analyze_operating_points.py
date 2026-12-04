"""Build shareable validation profiles and aggregate evaluation from the archived run."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve, roc_curve

from network_forensics.data.cicids import write_json
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.evaluation.operating_points import calibration, cluster_intervals, select_profiles
from network_forensics.models.training import feature_groups
from network_forensics.preprocessing.schema import project_features


def curve(x, y):
    indexes = np.unique(np.linspace(0, len(x) - 1, min(240, len(x))).astype(int))
    return [[round(float(x[i]), 7), round(float(y[i]), 7)] for i in indexes]


def connection_keys(data):
    addresses = data[["source_ip", "destination_ip"]].fillna("").astype(str).to_numpy()
    ports = data[["source_port", "destination_port"]].fillna(-1).astype(int).to_numpy()
    return [
        (proto, *sorted(((a, p), (b, q)))) for (a, b), (p, q), proto in zip(addresses, ports, data["protocol"])
    ]


def build(run, prepared, history, bundled, output):
    original = json.loads(history.read_text())["study"]
    dataset = pd.read_parquet(prepared)
    keys = connection_keys(dataset)
    exact, groups = feature_groups(project_features(dataset))
    results = {
        "source": "Archived CIC-IDS2017 course prediction scores",
        "rules": {"fpr_cap": 0.01, "recall_floor": 0.995, "bootstrap_draws": 400, "bootstrap_seed": 565},
        "cohort_class_counts": dataset["original_label"].value_counts().to_dict(),
        "category_group_support": dataset.assign(feature_group=groups).groupby("original_label")["feature_group"].nunique().to_dict(),
        "protocols": {},
    }
    records = []
    for protocol, split in original["protocols"].items():
        validation = pd.read_parquet(run / protocol / "validation_scores.parquet")
        names = [model["model"] for model in split["models"]]
        # Freeze every rule before opening the corresponding holdout file.
        frozen = {name: select_profiles(validation["target"], validation[name]) for name in names}
        holdout = pd.read_parquet(run / protocol / "test_scores.parquet")
        train_ids, test_ids = validation["prepared_row"], holdout["prepared_row"]
        assert not np.intersect1d(train_ids, test_ids).size
        seen_connections = {keys[i] for i in train_ids}
        row_groups = groups[test_ids]
        details = {
            "test_support": {str(k): int(v) for k, v in holdout["target"].value_counts().items()},
            "test_original_support": holdout["original_label"].value_counts().to_dict(),
            "exact_feature_overlap": int(np.isin(exact[test_ids], exact[train_ids]).sum()),
            "rounded_feature_overlap": int(np.isin(row_groups, groups[train_ids]).sum()),
            "connection_overlap_rows": sum(keys[i] in seen_connections for i in test_ids),
            "models": {},
        }
        y, vy = holdout["target"], validation["target"]
        for baseline in split["models"]:
            name = baseline["model"]
            s, vs = holdout[name], validation[name]
            saved = baseline["selection_threshold"]
            if score_metrics(y, s, saved) != baseline["test_selected"] or (
                score_metrics(vy, vs, saved) != baseline["validation_selected"]
            ):
                raise ValueError(f"Saved scores differ from the published historical measurements for {protocol}/{name}.")
            thresholds = {"Validated default": saved, **frozen[name]}
            precision, recall, _ = precision_recall_curve(y, s)
            fpr, tpr, _ = roc_curve(y, s)
            model = {
                "profiles": {}, "pr_curve": curve(recall, precision), "roc_curve": curve(fpr, tpr),
                "validation_calibration": calibration(vy, vs),
                "heldout_calibration": calibration(y, s),
                "heldout_interval": cluster_intervals(y, s, saved, row_groups),
                "hyperparameters": baseline["best_hyperparameters"],
                "cross_validation_f1": baseline["cv_f1"],
                "fit_tune_seconds": baseline["fit_tune_seconds"],
                "inference_seconds": baseline["inference_seconds"],
            }
            bundle = bundled / protocol / f"{name}.json"
            if bundle.is_file():
                model["artifact_sha256"] = json.loads(bundle.read_text())["sha256"]
            for profile, threshold in thresholds.items():
                if threshold is None:
                    model["profiles"][profile] = None
                    continue
                v, t = score_metrics(vy, vs, threshold), score_metrics(y, s, threshold)
                model["profiles"][profile] = {"threshold": threshold, "validation": v, "heldout": t}
                for cohort, result in (("validation", v), ("heldout", t)):
                    records.append({"protocol": protocol, "model": name, "profile": profile, "cohort": cohort, **result})
            labels = holdout.assign(
                flagged=s.ge(saved),
            ).groupby("original_label")["flagged"].agg(["sum", "size"])
            model["error_breakdown"] = {k: {"flagged": int(v["sum"]), "support": int(v["size"])} for k, v in labels.iterrows()}
            details["models"][name] = model
        results["protocols"][protocol] = details
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "OPERATING_POINTS.json", results)
    pd.DataFrame(records).to_csv(output / "tables" / "operating_points.csv", index=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run", type=Path, default=Path("results/experiments/course"))
    p.add_argument("--prepared", type=Path, default=Path("data/processed/cic2017-course/flows.parquet"))
    p.add_argument("--history", type=Path, default=Path("reports/paper/EXPERIMENT_EVIDENCE.json"))
    p.add_argument("--bundled", type=Path, default=Path("models/release"))
    p.add_argument("--output", type=Path, default=Path("reports/paper"))
    args = p.parse_args()
    (args.output / "tables").mkdir(parents=True, exist_ok=True)
    build(args.run, args.prepared, args.history, args.bundled, args.output)
