"""Versioned intersection of CIC-IDS2017 columns and the local PCAP extractor."""

from hashlib import sha256
import json

EXTRACTOR = "cic2017-biflow"
EXTRACTOR_VERSION = "1.0"
PREPROCESSING_VERSION = "1.0"
FLOW_TIMEOUT_US = 120_000_000

# Included fields use transport payload lengths; aggregate packet-length and
# flag columns with known legacy counting differences are deliberately omitted.
FEATURES = (
    "flow_duration", "total_fwd_packets", "total_backward_packets",
    "total_length_of_fwd_packets", "total_length_of_bwd_packets",
    "fwd_packet_length_max", "fwd_packet_length_min", "fwd_packet_length_mean",
    "fwd_packet_length_std", "bwd_packet_length_max", "bwd_packet_length_min",
    "bwd_packet_length_mean", "bwd_packet_length_std", "flow_bytes_per_second",
    "flow_packets_per_second", "flow_iat_mean", "flow_iat_std", "flow_iat_max",
    "flow_iat_min", "fwd_iat_total", "bwd_iat_total",
)
SCHEMA_HASH = sha256(json.dumps(FEATURES).encode()).hexdigest()
