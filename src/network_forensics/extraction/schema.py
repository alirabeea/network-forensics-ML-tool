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

PACKET_FEATURES = (
    "protocol_number", "first_payload_bytes", "first_transport_header_bytes",
    "first_tcp_syn", "first_tcp_ack", "first_tcp_rst", "first_payload_entropy",
    "first_payload_printable_fraction", "first_payload_zero_fraction",
)
CONTEXT_FEATURES = ("source_flows_60s", "source_peer_count_60s", "source_port_count_60s")
DATA_PACKET_FEATURES = (
    "payload_packet_count", "first_data_payload_bytes", "first_data_payload_entropy",
    "first_data_printable_fraction", "first_data_zero_fraction",
)
ENRICHED_FEATURES = (
    *FEATURES, *PACKET_FEATURES, *DATA_PACKET_FEATURES, *CONTEXT_FEATURES,
    "transport_payload_bytes", "forward_header_bytes", "backward_header_bytes",
    "syn_count", "ack_count", "fin_count", "rst_count",
)
FEATURE_SCHEMAS = {"legacy": FEATURES, "raw-pcap-v2": ENRICHED_FEATURES, "singleton-packet": PACKET_FEATURES}


def feature_schema_hash(schema):
    return sha256(json.dumps(FEATURE_SCHEMAS[schema]).encode()).hexdigest()
