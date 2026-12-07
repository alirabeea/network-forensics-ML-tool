"""Write private per-flow audit files and a redacted diagnostic summary."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from evaluate_optimization import evaluation_reference, frozen_score
from train_raw_ml import singleton
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.inference.ensemble import load_policy, policy_components, score_policy
from network_forensics.models.artifacts import load_model
from network_forensics.models.raw_features import model_features


def describe(values):
    eligible = np.asarray(values)[np.isfinite(values)]
    return {"covered": len(eligible), "min": float(eligible.min()) if len(eligible) else None,
            "median": float(np.median(eligible)) if len(eligible) else None,
            "max": float(eligible.max()) if len(eligible) else None}


def prepare_input(path, paired_day):
    if paired_day:
        return evaluation_reference(path, paired_day)[0]
    with path.open("rb") as handle:
        return PcapExtractor().extract(handle, enriched=True).flows


def analyze(frame, artifact_sets, policies, reference):
    disputed = frame["target"].eq(1).to_numpy() if "target" in frame else np.ones(len(frame), dtype=bool)
    evidence = {"flows": len(frame), "scope": "Paired malicious flows" if "target" in frame else "All extracted flows",
                "rows_in_scope": int(disputed.sum()), "models": {}, "ensembles": {}, "features": {}}
    values = {}
    for schema in ("legacy", "raw-pcap-v2", "singleton-packet"):
        subset = frame if schema != "singleton-packet" else frame.loc[singleton(frame)]
        if subset.empty:
            continue
        measured = model_features(subset, schema)
        train = model_features(reference if schema != "singleton-packet" else reference.loc[singleton(reference)], schema)
        invalid = (~np.isfinite(measured)).sum()
        outside = (measured.lt(train.min()) | measured.gt(train.max())).sum()
        evidence["features"][schema] = {"columns": measured.shape[1], "rows": len(measured),
                                         "nonfinite": invalid[invalid.gt(0)].to_dict(),
                                         "outside_development_range": outside[outside.gt(0)].to_dict()}
    for version, bundles in artifact_sets.items():
        outputs = {}
        for key, bundle in bundles.items():
            pipeline, meta = bundle
            scores, _ = frozen_score(frame, bundle, key)
            eligible = np.isfinite(scores)
            threshold = meta["threshold"]
            outputs[key] = scores
            feature_schema = meta.get("feature_schema", "legacy")
            values[f"{version}/{key}/score"] = scores
            values[f"{version}/{key}/threshold"] = threshold
            flag = scores >= threshold
            values[f"{version}/{key}/flag"] = pd.Series(flag, index=frame.index, dtype="boolean").where(eligible)
            evidence["models"][f"{version}/{key}"] = {
                **describe(scores[disputed]), "threshold": threshold, "flags": int((flag & eligible & disputed).sum()),
                "artifact": meta["sha256"], "schema": feature_schema, "score_kind": meta.get("score_kind", "supervised"),
            }
            if eligible.any() and hasattr(pipeline, "steps"):
                projected = model_features(frame.loc[eligible], feature_schema)
                transformed = pipeline[:-1].transform(projected)
                feature_names = pipeline[:-1].get_feature_names_out()
                for position, name in enumerate(feature_names):
                    values[f"{version}/{key}/preprocessed/{name}"] = pd.Series(transformed[:, position], index=projected.index)
        if version not in policies:
            continue
        policy = policies[version]
        joined = score_policy(policy, outputs, singleton(frame))
        values[f"{version}/ensemble/score"] = joined
        evidence["ensembles"][version] = {**describe(joined[disputed]), "threshold": policy["threshold"],
                                          "flags": int((joined[disputed] >= policy["threshold"]).sum())}
        for branch in policy["branches"]:
            in_scope = (np.ones(len(frame), dtype=bool) if branch["scope"] == "all" else
                        singleton(frame).to_numpy() == (branch["scope"] == "singleton"))
            if branch["method"] == "vote":
                for key, cutoff, weight in zip(branch["inputs"], branch["parameters"], branch["weights"], strict=True):
                    score = outputs[key]
                    values[f"{version}/{key}/vote_contribution"] = np.where(in_scope & np.isfinite(score),
                                                                            (score >= cutoff[0]) * weight, np.nan)
    return pd.concat([frame, pd.DataFrame(values, index=frame.index)], axis=1), evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, action="append", default=[])
    parser.add_argument("--models", default=Path("models/release"), type=Path)
    parser.add_argument("--development", default=Path("results/experiments/final-optimization/development.parquet"), type=Path)
    parser.add_argument("--output", default=Path(".runtime/optimization-diagnostics"), type=Path)
    parser.add_argument("--summary", default=Path("reports/paper/FINAL_DIAGNOSTICS.json"), type=Path)
    args = parser.parse_args()
    policies = {key: load_policy(args.models, filename=filename) for key, filename in
                (("release", "ensemble.json"), ("optimized", "ensemble-optimized.json"))}
    bundles = {version: {key: load_model(args.models / (path + ".joblib"))
                         for key, path in policy_components(policy).items()} for version, policy in policies.items()}
    bundles["original"] = {path.stem: load_model(path) for path in (args.models / "grouped").glob("*.joblib")}
    development = pd.read_parquet(args.development)
    summaries = {}
    args.output.mkdir(parents=True, exist_ok=True)
    for capture in args.capture:
        paired_day = next((day for day in ("Tuesday", "Monday") if capture.name.startswith(day + "-")), None)
        frame = prepare_input(capture, paired_day)
        values, evidence = analyze(frame, bundles, policies, development)
        values.to_parquet(args.output / (capture.stem + ".parquet"), index=False)
        summaries[capture.name] = {"sha256": file_sha256(capture), **evidence}
        print(capture.name, evidence["ensembles"], flush=True)
    write_json(args.summary, summaries)


if __name__ == "__main__":
    main()
