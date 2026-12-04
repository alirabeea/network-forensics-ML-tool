"""Acquire pinned original CIC-IDS2017 resources and reproducible bounded slices."""

import json
from pathlib import Path
import re
import shutil
import tempfile
from urllib.request import Request, urlopen

from network_forensics.data.cicids import MIRROR, file_sha256, write_json
from network_forensics.extraction.capture import trim_capture_prefix

ARCHIVE_SHA256 = "7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a"
CAPTURES = {
    "Monday": ("Monday-WorkingHours.pcap", 0, 67_108_863, 0,
               "3c9593ed5c99230e2a74645fc380f498953214c99bc6fa1cd42a2373f88b0e9d"),
    "Tuesday": ("Tuesday-WorkingHours.pcap", 2_000_004_424, 2_125_833_543, 92,
                "78b37f6c29880a260c9423399865cf43bc8b65c341567f42cace3a62fc064db2"),
    "Tuesday-late": ("Tuesday-WorkingHours.pcap", 4_000_001_608, 4_125_830_727, 92,
                     "79651b6235c124f0ad47ca484d96dcaf871eb41ca58a891b4b280594011c6fa4"),
}


def _fetch(url, target, *, start=None, stop=None, max_bytes):
    headers = {"User-Agent": "cs565-cicids2017-reproduction/1.0", "Accept-Encoding": "identity"}
    if start is not None:
        headers["Range"] = f"bytes={start}-{stop}"
    with urlopen(Request(url, headers=headers), timeout=60) as response, target.open("wb") as out:
        if start is not None:
            content_range = response.headers.get("Content-Range", "")
            if response.status != 206 or not re.fullmatch(fr"bytes {start}-{stop}/\d+", content_range):
                raise ValueError("The dataset mirror did not honor the requested byte range.")
        count = 0
        while chunk := response.read(1024 * 1024):
            count += len(chunk)
            if count > max_bytes:
                raise ValueError("The download exceeded its configured bound.")
            out.write(chunk)
        if start is not None and count != stop - start + 1:
            raise ValueError("The downloaded capture slice is incomplete.")


def acquire(output, *, archive=True, captures=()):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        temp = Path(scratch)
        if archive:
            url = MIRROR + "/csvs/GeneratedLabelledFlows.zip"
            destination = output / "GeneratedLabelledFlows.zip"
            if not destination.is_file() or file_sha256(destination) != ARCHIVE_SHA256:
                draft = temp / destination.name
                _fetch(url, draft, max_bytes=350_000_000)
                if file_sha256(draft) != ARCHIVE_SHA256:
                    raise ValueError("Original labeled archive checksum did not match the pinned release.")
                draft.replace(destination)
            print(f"{destination}  {ARCHIVE_SHA256}", flush=True)
        for key in captures:
            source, start, stop, header_length, expected = CAPTURES[key]
            url = f"{MIRROR}/pcaps/{source}"
            destination = output / f"{key}-bounded.pcapng"
            manifest = output / f"{key}-capture-provenance.json"
            if destination.is_file() and manifest.is_file():
                try:
                    provenance = json.loads(manifest.read_text())
                except json.JSONDecodeError:
                    provenance = {}
                if (isinstance(provenance, dict) and provenance.get("source_url") == url
                        and provenance.get("source_range_inclusive") == [start, stop]
                        and provenance.get("capture_sha256") == expected
                        and file_sha256(destination) == expected):
                    print(f"{destination}  {expected}  (verified local copy)", flush=True)
                    continue
            draft = temp / f"{key}.part"
            _fetch(url, draft, start=start, stop=stop, max_bytes=stop - start + 1)
            combined = draft
            if header_length:
                header = temp / f"{key}.header"
                _fetch(url, header, start=0, stop=header_length - 1, max_bytes=header_length)
                combined = temp / f"{key}.combined"
                with combined.open("wb") as dest, draft.open("rb") as payload:
                    dest.write(header.read_bytes())
                    shutil.copyfileobj(payload, dest)
            trimmed = temp / f"{key}-bounded.pcapng"
            with combined.open("rb") as source_stream, trimmed.open("wb") as dest:
                count = trim_capture_prefix(source_stream, dest)
            if not count:
                raise ValueError("The selected capture slice contained no complete packets.")
            checksum = file_sha256(trimmed)
            if checksum != expected:
                raise ValueError(f"The derived {key} capture did not match the pinned checksum.")
            trimmed.replace(destination)
            write_json(manifest, {
                "source_url": url, "source_range_inclusive": [start, stop],
                "header_bytes_from_start": header_length, "raw_range_sha256": file_sha256(draft),
                "capture_sha256": checksum, "packets_retained": count,
            })
            print(f"{destination}  {checksum}  ({count:,} packets)", flush=True)
