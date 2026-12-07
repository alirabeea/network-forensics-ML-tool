"""Replay the released scanner against capture files and original CIC pairs."""

import argparse
from pathlib import Path

from network_forensics.data.cicids import write_json
from network_forensics.evaluation.compatibility import compare_reference
from network_forensics.evaluation.metrics import score_metrics
from network_forensics.forensics.scan import scan_capture
from network_forensics.inference.analysis import ModelRequest
from network_forensics.inference.ensemble import load_policy, policy_components, required_components


def scan(path, directory, signatures, policy_file="ensemble.json"):
    policy = load_policy(directory, filename=policy_file)
    keys = required_components(policy)
    components = policy_components(policy)
    requests = [ModelRequest(identity, directory / (identity + ".joblib"))
                for key, identity in components.items() if key in keys and key not in {"packet", "anomaly"}]
    auxiliary = [ModelRequest(identity, directory / (identity + ".joblib"))
                 for key, identity in components.items() if key in {"packet", "anomaly"}]
    with path.open("rb") as capture:
        return scan_capture(capture, path.name, requests, policy=policy, auxiliary=auxiliary, signatures=signatures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, action="append", default=[])
    parser.add_argument("--cic", action="store_true")
    parser.add_argument("--signatures", action="store_true")
    parser.add_argument("--models", type=Path, default=Path("models/release"))
    parser.add_argument("--policy-file", default="ensemble.json", choices=["ensemble.json", "ensemble-optimized.json"])
    parser.add_argument("--output", type=Path, default=Path("results/experiments/ensemble/replays.json"))
    args = parser.parse_args()
    result = {"diagnostics": [], "paired_cic": {}}
    for path in args.capture:
        observed = scan(path, args.models, args.signatures, args.policy_file)
        summary = {key: observed.summary[key] for key in (
            "filename", "capture_sha256", "packets", "supported_packets", "flows", "ml_assessed_flows", "ml_flagged_flows",
            "flagged_flows", "ml_only", "signature_only", "both", "unmatched", "signature_alerts", "signatures",
            "analysis_seconds",
        )}
        summary["score_max"] = float(observed.flows["ensemble_score"].max()) if len(observed.flows) else None
        summary["components"] = {key: row["suspicious"] for key, row in observed.summary["models"].items()}
        result["diagnostics"].append(summary)
        print(path.name, summary["ml_flagged_flows"], summary["signature_alerts"], summary["flagged_flows"], flush=True)
    if args.cic:
        source = Path("data/raw")
        for filename in ("Monday-bounded.pcapng", "Tuesday-bounded.pcapng", "Tuesday-late-bounded.pcapng"):
            path = source / filename
            day = filename.split("-", 1)[0]
            report, _, pairs = compare_reference(path, source / "GeneratedLabelledFlows.zip", day,
                                                 resolution="second" if day == "Monday" else "minute")
            if not report["verified"]:
                raise ValueError(f"Historical reference parity failed for {filename}.")
            observed = scan(path, args.models, False, args.policy_file)
            joined = pairs[["flow_id", "original_label"]].merge(observed.flows[["flow_id", "ensemble_score"]],
                                                              on="flow_id", validate="one_to_one")
            result["paired_cic"][filename] = {
                "metrics": score_metrics(joined["original_label"].ne("BENIGN"), joined["ensemble_score"],
                                         observed.summary["threshold"]),
                "total_extracted": len(observed.flows),
            }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, result)


if __name__ == "__main__":
    main()
