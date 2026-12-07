"""Compare paired raw flows and independently supplied original CIC reference rows."""

from pathlib import Path

import numpy as np
import pandas as pd

from network_forensics.data.cicids import file_sha256, read_chunks, sources
from network_forensics.extraction.flows import PcapExtractor
from network_forensics.extraction.schema import EXTRACTOR, EXTRACTOR_VERSION, FEATURES, SCHEMA_HASH
from network_forensics.preprocessing.schema import normalize_labels, project_features

KEY = ["source_ip", "source_port", "destination_ip", "destination_port", "protocol_number", "start_second"]
ANCHORS = ["flow_duration", "total_fwd_packets", "total_backward_packets"]


def compare_reference(
    capture, archive, member_prefix="Monday", timezone="America/Halifax", *,
    resolution="second", clock_shift_hours=0, limits=None, enriched=False,
):
    capture, archive = Path(capture), Path(archive)
    with capture.open("rb") as source:
        extracted = PcapExtractor().extract(source, enriched=enriched, **({"limits": limits} if limits else {}))
    found = extracted.flows
    if found.empty:
        raise ValueError("Reference comparison requires supported flows in the capture.")
    if resolution not in ("second", "minute") or clock_shift_hours not in (0, 12):
        raise ValueError("Use second or minute resolution and a clock shift of 0 or 12 hours.")
    divisor = 60 if resolution == "minute" else 1
    found = found.assign(start_second=found["start_us"] // (1_000_000 * divisor))
    lower, upper = found["start_second"].agg(["min", "max"])
    frames, filenames = [], []
    with sources(archive) as entries:
        for name, opener in entries:
            if not name.casefold().startswith(member_prefix.casefold()):
                continue
            filenames.append(name)
            with opener() as stream:
                for chunk in read_chunks(stream):
                    dates = pd.to_datetime(chunk["timestamp"], format="mixed", dayfirst=True, errors="coerce")
                    dates += pd.Timedelta(hours=clock_shift_hours)
                    dates = dates.dt.tz_localize(timezone, ambiguous="raise", nonexistent="raise")
                    seconds = dates.astype("int64") // (10**9 * divisor)
                    keep = dates.notna() & seconds.between(lower, upper) & chunk["label"].notna()
                    if not keep.any():
                        continue
                    rows = chunk.loc[keep]
                    frame = project_features(rows)
                    for col in KEY[:-1]:
                        source_column = "protocol" if col == "protocol_number" else col
                        frame[col] = rows[source_column]
                    frame["start_second"] = seconds.loc[keep]
                    frame["original_label"] = normalize_labels(rows["label"])
                    frames.append(frame)
    if not frames:
        raise ValueError(f"No reference rows match the capture time range in timezone {timezone}.")
    ref = pd.concat(frames, ignore_index=True)
    # First remove ambiguous one-second identities in both streams. Count/duration
    # equality is independently scored on these, then used to isolate paired flows.
    candidates = found.drop_duplicates(KEY, keep=False).merge(
        ref.drop_duplicates(KEY, keep=False), on=KEY, suffixes=("", "_reference"), validate="one_to_one",
    )
    structural = np.ones(len(candidates), dtype=bool)
    for name in ANCHORS:
        structural &= candidates[name].eq(candidates[f"{name}_reference"]).to_numpy()
    paired = candidates.loc[structural].copy()
    if resolution == "minute":
        # Minute timestamps alone are too coarse. Pair on structural fields and
        # independent directional byte totals with uniqueness on both sides.
        identity = [*KEY, *ANCHORS, "total_length_of_fwd_packets", "total_length_of_bwd_packets"]
        paired = found.drop_duplicates(identity, keep=False).merge(
            ref.drop_duplicates(identity, keep=False), on=identity, suffixes=("", "_reference"),
            validate="one_to_one",
        )
    feature_results = {}
    for name in FEATURES:
        lhs = paired[name].to_numpy(dtype=float)
        reference_name = f"{name}_reference"
        rhs = paired.get(reference_name, paired[name]).to_numpy(dtype=float)
        # Older CSV exports round selected large IAT statistics to three significant figures.
        rtol = 0.005 if name in ("flow_iat_max", "flow_iat_min", "fwd_iat_total", "bwd_iat_total") else 1e-7
        close = np.isclose(lhs, rhs, rtol=rtol, atol=1e-8, equal_nan=True)
        feature_results[name] = {
            "agreement": float(close.mean()) if len(close) else None,
            "pairs": int(len(close)), "mismatches": int((~close).sum()), "rtol": rtol,
            "identity_anchor": reference_name not in paired.columns or name in ANCHORS,
        }
    protocols = {str(key): int(value) for key, value in paired["protocol_number"].value_counts().items()}
    report = {
        "capture": capture.name, "capture_sha256": extracted.capture_sha256,
        "reference_sha256": file_sha256(archive) if archive.is_file() else None,
        "reference_files": filenames, "timezone": timezone, "timestamp_resolution": resolution,
        "clock_shift_hours": clock_shift_hours, "schema_hash": SCHEMA_HASH,
        "extractor": EXTRACTOR, "extractor_version": EXTRACTOR_VERSION,
        "extraction": extracted.stats.as_dict(), "extracted_flows": len(found),
        "reference_rows_in_window": len(ref), "unambiguous_identity_pairs": len(candidates),
        "structurally_matched_pairs": len(paired), "pairs_by_protocol": protocols,
        "structural_match_fraction": int(structural.sum()) / len(candidates) if len(candidates) else None,
        "paired_label_counts": paired["original_label"].value_counts().to_dict(),
        "feature_agreement": feature_results,
    }
    report["verified"] = (
        len(paired) >= 100 and min(protocols.get("6", 0), protocols.get("17", 0)) >= 10
        and all(item["agreement"] is not None and item["agreement"] >= 0.99 for item in feature_results.values())
    )
    return report, found, paired
