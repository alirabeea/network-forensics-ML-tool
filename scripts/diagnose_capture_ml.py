"""Export per-flow baseline and candidate scores with descriptive feature drift."""

import argparse
from pathlib import Path

import pandas as pd

from network_forensics.data.cicids import write_json
from network_forensics.inference.analysis import ModelRequest, analyze_models
from network_forensics.preprocessing.schema import project_features


def profile(features):
    return {
        name: {
            "missing": int(values.isna().sum()),
            "zero": int(values.eq(0).sum()),
            "quantiles": {str(q): float(value) if pd.notna(value) else None
                          for q, value in values.quantile([0, 0.01, 0.5, 0.99, 1]).items()},
        }
        for name, values in features.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True, action="append")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cohort = pd.read_parquet(args.prepared / "flows.parquet")
    reference = project_features(cohort)
    requests = [ModelRequest(str(index), path) for index, path in enumerate(args.model)]
    with args.capture.open("rb") as source:
        batch = analyze_models(source, args.capture.name, requests)
    observed = project_features(batch.flows)
    exported = batch.flows.copy()
    comparisons = {}
    for request in requests:
        result = batch.models[request.key]
        identity = f"{result.summary['protocol']}/{result.summary['model']}"
        exported[f"{identity} score"] = result.scores
        exported[f"{identity} flag"] = result.flags
        comparisons[identity] = result.summary
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    exported.to_csv(out / "flow_scores.csv", index=False)
    outside = observed.lt(reference.min()) | observed.gt(reference.max())
    write_json(out / "diagnostics.json", {
        "prepared_rows": len(cohort), "capture_flows": len(observed),
        "prepared_reference": profile(reference), "capture": profile(observed),
        "outside_prepared_min_max_by_feature": outside.sum().to_dict(),
        "flows_outside_any_prepared_min_max": int(outside.any(axis=1).sum()),
        "models": comparisons,
    })


if __name__ == "__main__":
    main()
