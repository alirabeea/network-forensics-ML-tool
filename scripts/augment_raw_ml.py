"""Test a frozen raw-feature forest augmented with separately paired CIC traffic."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from network_forensics.data.acquire import ARCHIVE_SHA256, _fetch
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.extraction.capture import trim_capture_prefix
from network_forensics.extraction.schema import FEATURES
from network_forensics.models.artifacts import load_model, save_model
from network_forensics.models.raw_features import model_features
from train_raw_ml import GROUP_SCHEMA, SEED, development_sample, fingerprint, pick_candidate, summarize, timed_scores


def local_prefix(source, spec, download):
    path = source / f"{spec['day']}-ml-prefix.pcapng"
    if not path.is_file() and download:
        with TemporaryDirectory(dir=source) as scratch:
            raw, trimmed = Path(scratch) / "download", Path(scratch) / "trimmed"
            _fetch(spec["url"], raw, start=0, stop=spec["end"], max_bytes=spec["end"] + 1)
            if file_sha256(raw) != spec["raw_sha256"]:
                raise ValueError("CIC byte range SHA-256 mismatch.")
            with raw.open("rb") as bundle, trimmed.open("wb") as output:
                trim_capture_prefix(bundle, output)
            if file_sha256(trimmed) != spec["sha256"]:
                raise ValueError("Derived CIC prefix SHA-256 mismatch.")
            trimmed.replace(path)
    if file_sha256(path) != spec["sha256"]:
        raise ValueError("Local CIC prefix SHA-256 mismatch.")
    return path


def validated_rows(path, archive, day):
    report, found, paired = compare_reference(path, archive, day, resolution="minute", enriched=True)
    keep = np.ones(len(paired), dtype=bool)
    for field, result in report["feature_agreement"].items():
        reference = f"{field}_reference"
        if field in FEATURES and reference in paired:
            keep &= np.isclose(paired[field], paired[reference], rtol=result["rtol"], atol=1e-8, equal_nan=True)
    labels = paired.loc[keep, ["flow_id", "original_label"]]
    matched = found.merge(labels, on="flow_id", validate="one_to_one")
    matched["target"] = matched["original_label"].ne("BENIGN").astype(int)
    matched["label"] = matched["original_label"].where(matched["target"].eq(0), "Malicious").replace("BENIGN", "Benign")
    matched["detail"] = matched["original_label"]
    matched["group"] = matched["capture"] = f"CIC-IDS2017-{day}"
    matched["split"] = "dev" if day == "Wednesday" else "test"
    if len(matched) < 100:
        raise ValueError(f"Too few individually feature-verified labels in {day}.")
    return matched, {"unfiltered_pairs": len(paired), "verified_rows": len(matched),
                     "extracted_flows": len(found), "by_protocol_label": [
        [protocol, label, int(count)] for (protocol, label), count in matched.groupby(["protocol", "detail"]).size().items()
    ]}


def benchmark(args):
    original_cohort = pd.read_parquet(args.cohort_dir / "cohort.parquet")
    _, iot = development_sample(original_cohort)
    archive = args.source / "GeneratedLabelledFlows.zip"
    if file_sha256(archive) != ARCHIVE_SHA256:
        raise ValueError("Required original CIC-IDS2017 reference archive did not match.")
    config = json.loads(Path("configs/raw-ml-cic-prefixes.json").read_text())
    spec = {row["day"]: row for row in config}
    wednesday, preparation = validated_rows(local_prefix(args.source, spec["Wednesday"], args.download), archive, "Wednesday")
    development = pd.concat([iot, wednesday], ignore_index=True)
    fitted, model, _ = pick_candidate(development, GROUP_SCHEMA, "random_forest")
    thursday, holdout = validated_rows(local_prefix(args.source, spec["Thursday"], args.download), archive, "Thursday")
    independent = thursday.loc[~np.isin(fingerprint(thursday), fingerprint(development))]
    model["holdout_near_duplicates_removed"] = len(thursday) - len(independent)
    model["holdout_input"] = holdout
    model["additional_development_input"] = preparation
    model["source_manifest"] = config
    model["holdout_comparison"] = {}
    baselines = (
        ("IoT-23 forest", *load_model(Path("models/release/raw-pcap/random_forest.joblib"))),
        ("Original CIC grouped boosting", *load_model(Path("models/release/grouped/hist_gradient_boosting.joblib"))),
        ("IoT-23 plus Wednesday forest", fitted, {"threshold": model["threshold"], "feature_schema": GROUP_SCHEMA}),
    )
    for name, pipeline, metadata in baselines:
        data = model_features(independent, metadata.get("feature_schema", "legacy"))
        scores, seconds = timed_scores(pipeline, data)
        model["holdout_comparison"][name] = {
            **summarize(independent, scores, metadata["threshold"]), "inference_seconds": seconds,
        }
    iot_test = original_cohort.loc[original_cohort["split"].eq("test")]
    iot_repeat = iot_test.loc[~np.isin(fingerprint(iot_test), fingerprint(iot))]
    scores, seconds = timed_scores(fitted, model_features(iot_repeat, GROUP_SCHEMA))
    model["previous_iot_holdout_replay"] = {
        **summarize(iot_repeat, scores, model["threshold"]), "inference_seconds": seconds
    }
    sources = json.loads((args.cohort_dir / "sources.json").read_text())
    metadata = save_model(args.models / "mixed-pcap" / "random_forest.joblib", fitted, model="random_forest",
                          threshold=model["threshold"], protocol="mixed-pcap", seed=SEED,
                          provenance={"source": "IoT-23v2 plus paired Wednesday CIC-IDS2017",
                                      "iot_development": [record for record in sources if record["split"] == "dev"],
                                      "cic_wednesday": spec["Wednesday"], "cic_archive_sha256": ARCHIVE_SHA256},
                          validation=model["validation"]["metrics"], verified=True, feature_schema=GROUP_SCHEMA)
    model["artifact_sha256"] = metadata["sha256"]
    return model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("data/raw"))
    parser.add_argument("--cohort-dir", type=Path, default=Path("data/processed/raw-ml"))
    parser.add_argument("--output", type=Path, default=Path("results/experiments/raw-ml/augmentation.json"))
    parser.add_argument("--models", type=Path, default=Path("models/raw-ml"))
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    with threadpool_limits(limits=2):
        result = benchmark(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, result)


if __name__ == "__main__":
    main()
