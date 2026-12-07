"""Run a locally configured Suricata ruleset against an offline capture."""

from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from network_forensics.data.cicids import file_sha256
from network_forensics.forensics.report import wireshark_filter
from network_forensics.forensics import suricata_config

MAX_EVE_BYTES = 64 * 1024 * 1024
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# Suricata's decoder-events.rules assigns these IDs to invalid IP/transport checksums.
CHECKSUM_RULES = frozenset(range(2200073, 2200080))


def read_alerts(source):
    alerts = []
    for number, line in enumerate(source, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if event["event_type"] != "alert":
                continue
            rule = event["alert"]
            if type(rule["signature_id"]) is not int or not isinstance(rule["signature"], str):
                raise ValueError("Missing rule identity")
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"Invalid Suricata EVE record on line {number}.") from error
        alerts.append({
            **{key: event.get(key) for key in (
                "timestamp", "pcap_cnt", "src_ip", "dest_ip", "src_port", "dest_port", "proto", "flow_id",
            )},
            **{key: rule.get(key) for key in (
                "gid", "signature_id", "rev", "signature", "category", "severity", "action",
            )},
        })
    return alerts


def _key(protocol, a, ap, b, bp):
    origin = (str(ip_address(a)), int(ap))
    destination = (str(ip_address(b)), int(bp))
    return protocol, tuple(sorted((origin, destination)))


def _packet_number(value):
    return value if type(value) is int and value > 0 else None


def checksum_diagnostic(alert):
    return alert.get("gid") == 1 and alert.get("signature_id") in CHECKSUM_RULES


def correlate(alerts, flows):
    by_key = defaultdict(list)
    for row in flows.itertuples(index=False):
        by_key[_key(row.protocol, row.source_ip, row.source_port, row.destination_ip, row.destination_port)].append(row)
    findings = []
    for alert in alerts:
        packet = _packet_number(alert["pcap_cnt"])
        finding = {**alert, "evidence_type": "Capture checksum diagnostic" if checksum_diagnostic(alert) else "Signature match",
                   "extracted_flow_id": None,
                   "wireshark_filter": f"frame.number == {packet}" if packet else None}
        try:
            timestamp = datetime.fromisoformat(alert["timestamp"])
            delta = timestamp - EPOCH
            instant = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
            key = _key(alert["proto"], alert["src_ip"], alert["src_port"], alert["dest_ip"], alert["dest_port"])
        except (ValueError, TypeError, OverflowError):
            findings.append(finding)
            continue
        candidates = [
            row for row in by_key.get(key, ())
            if row.start_us <= instant <= row.end_us
            and (packet is None or row.first_packet <= packet <= row.last_packet)
        ]
        if len(candidates) == 1:
            row = candidates[0]
            finding["extracted_flow_id"] = row.flow_id
            finding["wireshark_filter"] = finding["wireshark_filter"] or wireshark_filter(row._asdict())
        findings.append(finding)
    return findings


def combined_counts(flows, alerts):
    ml = set(flows.loc[flows["prediction"].eq(1), "flow_id"])
    detections = [alert for alert in alerts if not checksum_diagnostic(alert)]
    signature = {alert["extracted_flow_id"] for alert in detections if alert["extracted_flow_id"] is not None}
    unmatched = set()
    for index, alert in enumerate(detections):
        if alert["extracted_flow_id"] is None:
            packet = _packet_number(alert["pcap_cnt"])
            unmatched.add(("packet", packet) if packet else ("alert", index))
    return {
        "ml_only": len(ml - signature), "signature_only_flows": len(signature - ml),
        "both": len(ml & signature), "unmatched_findings": len(unmatched),
        "combined": len(ml | signature) + len(unmatched),
        "unflagged_flows": len(flows) - len(ml | signature),
    }


def run_signatures(source, flows, *, capture_sha256=None, settings=None):
    """Scan a seekable capture with the validated local Suricata engine."""
    settings = settings if settings is not None else suricata_config.resolve()
    if not settings.ready:
        return {"status": "unavailable", "detail": settings.detail, "alerts": []}
    paths, validated = settings.paths, settings.validation
    start = perf_counter()
    try:
        with TemporaryDirectory(prefix="cs565-suricata-") as scratch:
            directory = Path(scratch)
            capture = directory / "capture"
            # Keep the uploaded capture and loaded rules fixed for this scan.
            with capture.open("wb") as dest:
                source.seek(0)
                shutil.copyfileobj(source, dest)
            if capture_sha256 is not None and file_sha256(capture) != capture_sha256:
                raise ValueError("The capture changed between extraction and the signature scan.")
            pinned_rules = directory / "snapshot.rules"
            shutil.copyfile(paths.rules, pinned_rules)
            if (file_sha256(pinned_rules) != validated.rules_sha256
                    or file_sha256(paths.config) != validated.config_sha256):
                raise ValueError("Suricata rules or YAML changed after validation. Retry the scan.")
            eve = directory / "eve.json"
            base = suricata_config.command(paths, directory, rules=pinned_rules)
            output = suricata_config.run([*base, "-r", str(capture), "--runmode", "single"], 180)
            if suricata_config.loaded_count(output) != validated.rules_loaded:
                raise ValueError("The offline scan loaded a different number of rules than configuration validation.")
            if file_sha256(paths.config) != validated.config_sha256:
                raise ValueError("Suricata configuration changed during the scan.")
            if not eve.is_file():
                raise ValueError("Suricata did not produce eve.json. Check the EVE alert output configuration.")
            if eve.stat().st_size > MAX_EVE_BYTES:
                raise ValueError("EVE output exceeds the review limit.")
            with eve.open(encoding="utf-8") as log:
                alerts = correlate(read_alerts(log), flows)
            return {"status": "complete", "engine": validated.version, "rules_loaded": validated.rules_loaded,
                    "rules_sha256": validated.rules_sha256, "config_sha256": validated.config_sha256,
                    "ruleset": settings.provenance,
                    "seconds": perf_counter() - start, "alerts": alerts}
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        return {"status": "failed", "detail": suricata_config.command_error(exc),
                "alerts": [], "seconds": perf_counter() - start}
