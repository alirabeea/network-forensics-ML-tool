"""Run a locally configured Suricata ruleset against an offline capture."""

from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from network_forensics.data.cicids import file_sha256
from network_forensics.forensics.report import wireshark_filter

MAX_EVE_BYTES = 64 * 1024 * 1024
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def read_alerts(source):
    alerts = []
    for line in source:
        event = json.loads(line)
        if event["event_type"] != "alert":
            continue
        rule = event["alert"]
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


def correlate(alerts, flows):
    by_key = defaultdict(list)
    for row in flows.itertuples(index=False):
        by_key[_key(row.protocol, row.source_ip, row.source_port, row.destination_ip, row.destination_port)].append(row)
    findings = []
    for alert in alerts:
        packet = _packet_number(alert["pcap_cnt"])
        finding = {**alert, "extracted_flow_id": None,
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
    signature = {alert["extracted_flow_id"] for alert in alerts if alert["extracted_flow_id"] is not None}
    unmatched = set()
    for index, alert in enumerate(alerts):
        if alert["extracted_flow_id"] is None:
            packet = _packet_number(alert["pcap_cnt"])
            unmatched.add(("packet", packet) if packet else ("alert", index))
    return {
        "ml_only": len(ml - signature), "signature_only_flows": len(signature - ml),
        "both": len(ml & signature), "unmatched_findings": len(unmatched),
        "combined": len(ml | signature) + len(unmatched),
        "unflagged_flows": len(flows) - len(ml | signature),
    }


def run_signatures(source, flows, *, capture_sha256=None):
    """Consume a seekable capture; executable and config come from the operator."""
    config = os.environ.get("CS565_SURICATA_CONFIG")
    rules = os.environ.get("CS565_SURICATA_RULES")
    engine = shutil.which("suricata")
    if not (engine and config and rules and Path(config).is_file() and Path(rules).is_file()):
        return {"status": "unavailable", "detail": "Install Suricata and configure the YAML and rules paths.", "alerts": []}
    start = perf_counter()
    try:
        with TemporaryDirectory(prefix="cs565-suricata-") as scratch:
            directory = Path(scratch)
            capture = directory / "capture"
            # Snapshot the exact input and rules used by both the config test and scan.
            with capture.open("wb") as dest:
                source.seek(0)
                shutil.copyfileobj(source, dest)
            if capture_sha256 is not None and file_sha256(capture) != capture_sha256:
                raise ValueError("The capture changed between extraction and the signature scan.")
            pinned_rules = directory / "snapshot.rules"
            shutil.copyfile(rules, pinned_rules)
            config = str(Path(config).resolve())
            config_hash = file_sha256(config)
            base = [engine, "-c", config, "-S", str(pinned_rules), "-l", scratch, "-v",
                    "--init-errors-fatal", "--set", "default-log-dir=" + scratch,
                    "--set", "unix-command.enabled=no"]

            def run(args, timeout):
                return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, errors="replace", timeout=timeout, check=True).stdout

            version = run([engine, "-V"], 10).strip()
            validation = run([*base, "-T"], 45)
            match = re.search(r"(\d+) rules successfully loaded", validation)
            if not match or not int(match[1]):
                raise ValueError("Suricata did not report a positive loaded rule count.")
            eve = directory / "eve.json"
            eve.unlink(missing_ok=True)
            run([*base, "-r", str(capture), "--runmode", "single"], 180)
            if file_sha256(config) != config_hash:
                raise ValueError("Suricata configuration changed during the scan.")
            if eve.stat().st_size > MAX_EVE_BYTES:
                raise ValueError("EVE output exceeds the review limit.")
            with eve.open(encoding="utf-8") as log:
                alerts = correlate(read_alerts(log), flows)
            return {"status": "complete", "engine": version, "rules_loaded": int(match[1]),
                    "rules_sha256": file_sha256(pinned_rules), "config_sha256": config_hash,
                    "seconds": perf_counter() - start, "alerts": alerts}
    except subprocess.CalledProcessError as exc:
        tail = " ".join((exc.stdout or "").splitlines()[-3:])
        return {"status": "failed", "detail": f"Suricata exited with status {exc.returncode}. {tail}",
                "alerts": [], "seconds": perf_counter() - start}
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as exc:
        return {"status": "failed", "detail": str(exc), "alerts": [], "seconds": perf_counter() - start}
