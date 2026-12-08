"""Reconstruct consistent features and structurally join publisher labels to raw captures."""

import argparse
from datetime import datetime
import io
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from urllib.request import urlopen
import shutil

import pandas as pd

from evaluate_iot23 import match_reference, reference_rows
from network_forensics.data.cicids import file_sha256, write_json
from network_forensics.extraction.capture import CaptureError, records
from network_forensics.extraction.flows import PcapExtractor

MAX_RECORDS = 120_000
MAX_PREFIX_BYTES = 64 * 1024**2


def checked_input(path, url, expected, download, *, prefix_limit=None, is_label=False):
    if not path.exists() and download:
        path.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=path.parent) as scratch:
            staging = Path(scratch) / path.name
            with urlopen(url, timeout=120) as response, staging.open("wb") as output:
                if prefix_limit is None:
                    shutil.copyfileobj(response, output)
                else:
                    data = response.read(prefix_limit)
                    if is_label:
                        data = data[:data.rfind(b"\n") + 1]
                    output.write(data)
            if file_sha256(staging) != expected:
                raise ValueError(f"Publisher download checksum mismatch: {url}")
            staging.replace(path)
    observed = file_sha256(path)
    if observed != expected:
        raise ValueError(f"Unexpected input SHA-256 for {path}: {observed}")
    return observed


def bounded_bytes(path, *, partial=False):
    # Preserve the original record bytes, link type, and timestamp resolution.
    with path.open("rb") as source:
        _, packets = records(source)
        boundary = source.tell()
        try:
            for index, _ in enumerate(packets, 1):
                if source.tell() > MAX_PREFIX_BYTES or index > MAX_RECORDS:
                    break
                boundary = source.tell()
        except CaptureError:
            if not partial or not boundary:
                raise
        source.seek(0)
        return source.read(boundary)


def verify_capture_date(url, capture_start):
    match = re.search(r"/(\d{4}-\d{2}-\d{2})-\d{2}-\d{2}-\d{2}", url)
    if not match:
        return
    if not capture_start:
        raise ValueError("A publisher capture with a named recording date has no packet timestamps.")
    declared = datetime.strptime(match[1], "%Y-%m-%d").date()
    observed = datetime.fromisoformat(capture_start).date()
    if abs((observed - declared).days) > 1:
        raise ValueError(f"Capture identity mismatch: publisher filename date {declared}, first packet date {observed}.")


def prepare(args):
    manifest = json.loads(args.manifest.read_text())
    selected_split = getattr(args, "split", None)
    if selected_split:
        manifest = [capture for capture in manifest if capture["split"] == selected_split]
    if not manifest:
        raise ValueError("The manifest contains no captures for the requested split.")
    captures = []
    args.output.mkdir(parents=True, exist_ok=True)
    provenance = []
    identities = {}
    for spec in manifest:
        capture = args.source / spec["capture"] / "capture.pcap"
        labels = capture.with_name("conn.labeled")
        inputs = {
            "capture_sha256": checked_input(capture, spec["capture_url"], spec["capture_sha256"], args.download,
                                            prefix_limit=spec.get("capture_prefix_limit")),
            "labels_sha256": checked_input(labels, spec["labels_url"], spec["labels_sha256"], args.download,
                                           prefix_limit=spec.get("labels_prefix_limit"), is_label=True),
        }
        if "capture_prefix_limit" in spec or not getattr(args, "complete", False):
            prefix = bounded_bytes(capture, partial="capture_prefix_limit" in spec)
            extracted = PcapExtractor().extract(io.BytesIO(prefix), enriched=True)
            processed_bytes = len(prefix)
        else:
            with capture.open("rb") as source:
                extracted = PcapExtractor().extract(source, enriched=True)
            processed_bytes = capture.stat().st_size
        verify_capture_date(spec["capture_url"], extracted.stats.capture_start)
        if extracted.capture_sha256 in identities:
            raise ValueError(f"Packet prefix is shared by {spec['capture']} and {identities[extracted.capture_sha256]}.")
        identities[extracted.capture_sha256] = spec["capture"]
        reference = reference_rows(labels, benign_recording=spec["capture"].startswith("CTU-Honeypot-"))
        matched = match_reference(extracted.flows, reference)
        matched["target"] = matched["label"].eq("Malicious").astype("int8")
        matched["capture"] = spec["capture"]
        matched["group"] = spec["group"]
        matched["split"] = spec["split"]
        captures.append(matched)
        entry = {
            **spec, **inputs, "prefix_sha256": extracted.capture_sha256, "prefix_bytes": processed_bytes,
            "first_packet_utc": extracted.stats.capture_start,
            "complete_file": processed_bytes == capture.stat().st_size and "capture_prefix_limit" not in spec,
            "packets": extracted.stats.packets,
            "extracted_flows": len(extracted.flows), "reference_tcp_udp": len(reference), "matched": len(matched),
            "label_counts": matched["label"].value_counts().to_dict(),
            "detail_counts": matched.loc[matched["target"].eq(1), "detail"].value_counts().to_dict(),
        }
        provenance.append(entry)
        print(spec["capture"], entry["matched"], entry["label_counts"], flush=True)
    pd.concat(captures, ignore_index=True).to_parquet(args.output / "cohort.parquet", index=False)
    write_json(args.output / "sources.json", provenance)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("configs/raw-ml-iot23.json"))
    parser.add_argument("--source", type=Path, default=Path("data/raw/iot23v2"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/raw-ml"))
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--split", help="Prepare only captures with this manifest split.")
    parser.add_argument("--complete", action="store_true", help="Process complete hash-pinned files within the extractor limits.")
    prepare(parser.parse_args())


if __name__ == "__main__":
    main()
