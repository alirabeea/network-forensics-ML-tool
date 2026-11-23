import io
import struct

import dpkt
import pandas as pd
import pytest

from network_forensics.extraction.capture import CaptureError, trim_capture_prefix
from network_forensics.extraction.flows import Limits, PcapExtractor
from network_forensics.extraction.schema import FEATURES
from tests.conftest import capture, packet


@pytest.mark.parametrize("ng", [True, False])
def test_bidirectional_tcp_udp_timing_and_schema(traffic, ng):
    result = PcapExtractor().extract(capture(traffic, ng=ng))
    assert result.stats.packets == result.stats.supported_packets == 5
    assert list(result.flows.columns[-len(FEATURES):]) == list(FEATURES)
    tcp, udp = result.flows.to_dict("records")
    assert (tcp["protocol"], udp["protocol"]) == ("TCP", "UDP")
    assert tcp["source_ip"] == udp["source_ip"] == "192.0.2.1"
    assert (tcp["total_fwd_packets"], tcp["total_backward_packets"]) == (2, 1)
    assert (tcp["flow_duration"], udp["flow_duration"]) == (200_000, 100_000)
    assert tcp["fwd_packet_length_mean"] == 2.5
    assert tcp["fwd_packet_length_std"] == pytest.approx(5 / 2**0.5)
    assert tcp["bwd_packet_length_max"] == 2
    assert tcp["flow_iat_mean"] == 100_000
    assert tcp["fwd_iat_total"] == 200_000
    assert tcp["syn_count"] == tcp["fin_count"] == 1
    assert (tcp["first_packet"], tcp["last_packet"]) == (1, 3)
    assert udp["transport_payload_bytes"] == 7


def test_legacy_ethernet_padding_and_timeout_reverse_direction():
    a, b = "192.0.2.1", "198.51.100.2"
    frame = [
        (1, packet(a, b, 24001, 443, pad=True)),
        (122, packet(b, a, 443, 24001, pad=True)),
    ]
    output = PcapExtractor().extract(capture(frame))
    first, second = output.flows.to_dict("records")
    assert first["termination"] == "timeout"
    assert second["source_ip"] == a
    assert second["total_backward_packets"] == 1
    assert second["total_length_of_bwd_packets"] == 6
    assert second["transport_payload_bytes"] == 0
    assert pd.isna(second["flow_packets_per_second"])


def test_invalid_empty_and_packet_resource_limits(traffic):
    assert PcapExtractor().extract(capture([])).flows.empty
    with pytest.raises(CaptureError, match="empty"):
        PcapExtractor().extract(io.BytesIO())
    with pytest.raises(CaptureError, match="Unrecognized"):
        PcapExtractor().extract(io.BytesIO(b"invalid capture"))
    with pytest.raises(CaptureError, match="Truncated"):
        PcapExtractor().extract(io.BytesIO(capture(traffic).getvalue()[:-10]))
    with pytest.raises(CaptureError, match="exceeds"):
        PcapExtractor().extract(capture(traffic), Limits(max_bytes=12))
    with pytest.raises(CaptureError, match="packets"):
        PcapExtractor().extract(capture(traffic), Limits(max_packets=2))
    with pytest.raises(CaptureError, match="flows"):
        PcapExtractor().extract(capture(traffic), Limits(max_flows=1))


def test_skipped_unsupported_truncated_and_malformed_records(traffic):
    unsupported = bytes(dpkt.ethernet.Ethernet(type=0x0806, src=b"a" * 6, dst=b"b" * 6, data=b"\0" * 28))
    src = capture([traffic[0], (11, unsupported), (12, b"x")])
    src.seek(24)
    header = src.read(16)
    endian = "<" if src.getvalue()[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    sec, sub, count, wire = struct.unpack(endian + "IIII", header)
    prefix = src.getvalue()[:24] + struct.pack(endian + "IIII", sec, sub, count, wire + 10)
    result = PcapExtractor().extract(io.BytesIO(prefix + src.read()))
    assert result.stats.packets == 3
    assert result.stats.truncated_packets == result.stats.unsupported_packets == result.stats.malformed_packets == 1
    assert result.flows.empty


@pytest.mark.parametrize("ng", [True, False])
def test_trim_only_partial_tail(traffic, ng):
    src = io.BytesIO(capture(traffic, ng=ng).getvalue()[:-3])
    dest = io.BytesIO()
    assert trim_capture_prefix(src, dest) == 4
    assert PcapExtractor().extract(dest).stats.packets == 4


def test_missing_parser_has_actionable_error(monkeypatch, traffic):
    from network_forensics.extraction import flows

    monkeypatch.setattr(flows, "dpkt", None)
    with pytest.raises(CaptureError, match="dpkt extractor dependency"):
        PcapExtractor().extract(capture(traffic))
