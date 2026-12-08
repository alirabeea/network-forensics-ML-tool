"""Compare fixed and size-specific CIC thresholds on the same held-out feature vectors."""

from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.model_selection import GroupKFold
from threadpoolctl import threadpool_limits

from evaluate_optimization import read
from train_expanded_cic import dataset_partition, matched_diagnostic_vectors, stratified_order
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.discrimination import development_point
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.extraction.schema import FEATURES
from network_forensics.models.artifacts import load_model, predict_scores

ROOT = Path("results/experiments/cic-expanded")
FEATURE_FILE = Path("data/processed/cic2017-expanded/unique.parquet")
MODEL = Path("models/research/expanded-cic/hist_gradient_boosting.joblib")
OUTPUT = Path("reports/paper/ADAPTIVE_LEARNING.json")


def main():
    historic = read(ROOT / "frozen.json")
    prior, meta = load_model(MODEL)
    legacy = {row["training_rows"]: row for row in historic["learning"] if row["model"] == meta["model"]}
    frame = pd.read_parquet(FEATURE_FILE)
    diag = matched_diagnostic_vectors(Path("data/raw"))
    training, test = dataset_partition(frame.loc[~frame["near"].isin(diag)])
    del frame
    if len(training) != historic["matrix"]["training"] or len(test) != historic["matrix"]["test"]:
        raise ValueError("The fixed CIC reporting partition changed.")
    if not test["near"].equals(pd.read_parquet(ROOT / "test.parquet", columns=["near"])["near"]):
        raise ValueError("The held-out vectors are not identical to the original measurement.")
    order = stratified_order(training)
    results = []
    with threadpool_limits(limits=4):
        for size in (10_000, 100_000, 500_000, len(training)):
            frame = training.iloc[order[:size]] if size < len(training) else training
            x = frame.loc[:, FEATURES]
            y, days = frame["target"].to_numpy(), frame["day"].to_numpy()
            near = frame["near"].to_numpy()
            oof, folds = np.full(size, np.nan), []
            start = perf_counter()
            for fit, validation in GroupKFold(5).split(x, y, groups=days):
                curated = fit[~np.isin(near[fit], near[validation])]
                pipeline = clone(prior).fit(x.iloc[curated], y[curated])
                oof[validation] = predict_scores(pipeline, x.iloc[validation])
                folds.append({"day": str(days[validation][0]), "fit_rows": len(curated),
                              "validation_rows": len(validation), "purged_near_duplicates": len(fit) - len(curated)})
            point = development_point(y, oof, frame["capture_file"].to_numpy())
            tuning_seconds = perf_counter() - start
            start = perf_counter()
            pipeline = clone(prior).fit(x, y) if size < len(training) else prior
            training_seconds = perf_counter() - start if size < len(training) else legacy[size]["training_seconds"]
            start = perf_counter()
            test_scores = predict_scores(pipeline, test.loc[:, FEATURES])
            inference_seconds = perf_counter() - start
            original = score_metrics(test["target"], test_scores, meta["threshold"])
            if any(original[key] != legacy[size]["metrics"][key] for key in ("tp", "fp", "tn", "fn")):
                raise ValueError(f"The frozen threshold result differs from the original for {size} rows.")
            revised = score_metrics(test["target"], test_scores, point["threshold"])
            results.append({"training_rows": size, "class_counts": frame["target"].value_counts().to_dict(),
                            "capture_counts": frame["capture_file"].value_counts().to_dict(), "folds": folds,
                            "training_seconds": training_seconds, "recalibration_seconds": tuning_seconds,
                            "inference_seconds": inference_seconds, "validation": point,
                            "fixed": original, "recalibrated": revised})
            print(size, "fixed", original["balanced_accuracy"], "recalibrated", revised["balanced_accuracy"], flush=True)
    write_json(OUTPUT, {"schema": 1, "dataset_sha256": file_sha256(FEATURE_FILE), "artifact_sha256": meta["sha256"],
                        "test_sha256": file_sha256(ROOT / "test.parquet"),
                        "protocol": "Same feature-group 80/20 diagnostic split. Five development-day folds with near-duplicate purging.",
                        "points": results})


if __name__ == "__main__":
    main()
