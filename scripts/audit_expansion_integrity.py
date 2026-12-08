"""Record redacted data integrity evidence from the quarantined and source cohorts."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.models.raw_features import model_features
from network_forensics.models.training import feature_groups

MALWARE = "CTU-IoT-Malware-Capture-7-1"
HONEYPOT = "CTU-Honeypot-Capture-7-1"
KEY = ["flow_id", "start_us", "source_ip", "destination_ip", "source_port", "destination_port", "protocol"]


def item(folder, name):
    return next(entry for entry in json.loads((folder / "sources.json").read_text()) if entry["capture"] == name)


def audit(raw, quarantined, development):
    malware = item(raw, MALWARE)
    honeypot = item(quarantined, HONEYPOT)
    a = pd.read_parquet(raw / "cohort.parquet")
    b = pd.read_parquet(quarantined / "cohort.parquet")
    a, b = a.loc[a["capture"].eq(MALWARE)], b.loc[b["capture"].eq(HONEYPOT)]
    mapped = a.merge(b, on=KEY, validate="one_to_one", suffixes=("_malware", "_honeypot"))
    exact_a = feature_groups(model_features(a, "raw-pcap-v2"))[0]
    exact_b = feature_groups(model_features(b, "raw-pcap-v2"))[0]
    source = pd.read_parquet(development)
    missing = source.loc[source["label"].isna()]
    trusted = missing["original_label"].eq("BENIGN") & missing["detail"].eq("BENIGN") & missing["target"].eq(0)
    if (malware["prefix_sha256"] != honeypot["prefix_sha256"] or not len(mapped)
            or not trusted.all() or not missing["group"].eq("CIC laboratory").all()):
        raise ValueError("The archived inputs do not match the documented identity issue.")
    records = {
        "malware": {**malware, "first_matched_utc": a["start_time"].min()},
        "quarantined": {**honeypot, "first_matched_utc": b["start_time"].min()},
        "shared_flow_identifiers": len(mapped),
        "matching_feature_fingerprint_sequences": bool(np.array_equal(exact_a, exact_b)),
        "label_disagreements": int(mapped["target_malware"].ne(mapped["target_honeypot"]).sum()),
        "invalidated_cohorts": ["fresh_capture"],
        "missing_generic_label_field": len(missing),
        "cic_verified_benign": int(trusted.sum()),
        "cic_capture_counts": missing["capture"].value_counts().to_dict(),
        "development_sha256": file_sha256(development),
    }
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, default=Path("data/processed/raw-ml"))
    parser.add_argument("--quarantined", type=Path, default=Path("data/processed/discrimination-test"))
    parser.add_argument("--development", type=Path, default=Path("results/experiments/final-optimization/development.parquet"))
    parser.add_argument("--output", type=Path, default=Path("results/experiments/cic-expanded/integrity.json"))
    args = parser.parse_args()
    write_json(args.output, audit(args.raw, args.quarantined, args.development))
