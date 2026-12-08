"""Extract directional transport statistics from offline captures."""

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from heapq import heappop, heappush
import ipaddress
import math
import struct
from time import perf_counter
from typing import BinaryIO, Callable

try:
    import dpkt
except ModuleNotFoundError:
    dpkt = None
import pandas as pd

from .capture import CaptureError, records
from .enriched import payload_statistics, with_context
from .schema import DATA_PACKET_FEATURES, EXTRACTOR, EXTRACTOR_VERSION, FEATURES, FLOW_TIMEOUT_US, PACKET_FEATURES

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
ACTIVITY_GAP_US = 5_000_000
MAX_BYTES = 128 * 1024**2
MAX_PACKETS = 1_500_000
MAX_FLOWS = 150_000
METADATA = (
    "flow_id", "source_ip", "destination_ip", "source_port", "destination_port",
    "protocol", "protocol_number", "start_time", "end_time", "start_us", "end_us",
    "first_packet", "last_packet", "termination", "forward_header_bytes",
    "backward_header_bytes", "cic_payload_bytes", "transport_payload_bytes", "forward_backward_packet_ratio",
    "active_mean_us", "idle_mean_us", "syn_count", "ack_count", "fin_count", "rst_count",
    "packet_length_min", "packet_length_max", "packet_length_mean", "packet_length_std",
)


@dataclass(frozen=True)
class Limits:
    max_bytes: int = MAX_BYTES
    max_packets: int = MAX_PACKETS
    max_flows: int = MAX_FLOWS

    def __post_init__(self):
        for name, upper in (("max_bytes", MAX_BYTES), ("max_packets", MAX_PACKETS), ("max_flows", MAX_FLOWS)):
            if not 1 <= getattr(self, name) <= upper:
                raise ValueError(f"{name} must be between 1 and {upper:,}.")


@dataclass
class CaptureStats:
    format: str
    size_bytes: int
    packets: int = 0
    supported_packets: int = 0
    unsupported_packets: int = 0
    malformed_packets: int = 0
    truncated_packets: int = 0
    out_of_order_packets: int = 0
    singleton_flows: int = 0
    zero_duration_flows: int = 0
    capture_start: str | None = None
    capture_end: str | None = None
    extraction_seconds: float = 0.0
    packet_protocols: dict[str, int] = field(default_factory=dict)
    unsupported_reasons: dict[str, int] = field(default_factory=dict)
    link_types: dict[str, int] = field(default_factory=dict)

    def as_dict(self):
        return asdict(self)


@dataclass
class Extraction:
    flows: pd.DataFrame
    stats: CaptureStats
    capture_sha256: str


@dataclass
class Moments:
    count: int = 0
    total: int = 0
    squares: int = 0
    minimum: int = 0
    maximum: int = 0

    def add(self, value):
        if self.count == 0:
            self.minimum = self.maximum = value
        else:
            self.minimum = min(self.minimum, value)
            self.maximum = max(self.maximum, value)
        self.count += 1
        self.total += value
        self.squares += value * value

    @property
    def mean(self):
        return self.total / self.count if self.count else 0.0

    @property
    def std(self):
        if self.count < 2:
            return 0.0
        return math.sqrt((self.count * self.squares - self.total**2) / (self.count * (self.count - 1)))


@dataclass
class Flow:
    origin: tuple
    peer: tuple
    protocol: int
    start: int
    first_packet: int
    last: int = field(init=False)
    last_packet: int = field(init=False)
    lengths: tuple = field(default_factory=lambda: (Moments(), Moments()))
    iats: tuple = field(default_factory=lambda: (Moments(), Moments()))
    headers: list = field(default_factory=lambda: [0, 0])
    transport_bytes: int = 0
    last_direction: list = field(default_factory=lambda: [None, None])
    overall_length: Moments = field(default_factory=Moments)
    overall_iat: Moments = field(default_factory=Moments)
    active: Moments = field(default_factory=Moments)
    idle: Moments = field(default_factory=Moments)
    active_start: int = field(init=False)
    flags: list = field(default_factory=lambda: [0, 0, 0, 0])
    first_packet_features: tuple = ()
    data_packets: int = 0
    first_data_features: tuple = (0, 0.0, 0.0, 0.0)

    def __post_init__(self):
        self.last = self.active_start = self.start
        self.last_packet = self.first_packet

    def observe_data(self, payload, size):
        if not self.data_packets:
            self.first_data_features = (size, *payload_statistics(payload))
        self.data_packets += 1

    def add(self, source, timestamp, index, payload, wire_payload, headers, flags):
        direction = int(source != self.origin)
        timestamp = max(timestamp, self.last)
        if self.overall_length.count:
            gap = timestamp - self.last
            self.overall_iat.add(gap)
            if gap > ACTIVITY_GAP_US:
                self.active.add(self.last - self.active_start)
                self.idle.add(gap)
                self.active_start = timestamp
        previous = self.last_direction[direction]
        if previous is not None:
            self.iats[direction].add(timestamp - previous)
        self.last_direction[direction] = self.last = timestamp
        self.last_packet = index
        self.lengths[direction].add(payload)
        self.overall_length.add(payload)
        self.headers[direction] += headers
        self.transport_bytes += wire_payload
        for index, mask in enumerate((dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST)):
            self.flags[index] += bool(flags & mask)

    def row(self, reason):
        fwd, bwd = self.lengths
        duration = self.last - self.start
        total = fwd.total + bwd.total
        self.active.add(self.last - self.active_start)
        values = (
            duration, fwd.count, bwd.count, fwd.total, bwd.total,
            fwd.maximum, fwd.minimum, fwd.mean, fwd.std,
            bwd.maximum, bwd.minimum, bwd.mean, bwd.std,
            total * 1_000_000 / duration if duration else math.nan,
            (fwd.count + bwd.count) * 1_000_000 / duration if duration else math.nan,
            self.overall_iat.mean, self.overall_iat.std, self.overall_iat.maximum,
            self.overall_iat.minimum, self.iats[0].total, self.iats[1].total,
        )
        enriched = (*self.first_packet_features, self.data_packets, *self.first_data_features) if self.first_packet_features else ()
        return (
            f"F{self.first_packet:08d}", str(ipaddress.ip_address(self.origin[0])),
            str(ipaddress.ip_address(self.peer[0])), self.origin[1], self.peer[1],
            "TCP" if self.protocol == 6 else "UDP", self.protocol,
            _timestamp(self.start), _timestamp(self.last), self.start, self.last,
            self.first_packet, self.last_packet, reason, *self.headers, total, self.transport_bytes,
            fwd.count / bwd.count if bwd.count else math.nan, self.active.mean, self.idle.mean,
            *self.flags, self.overall_length.minimum, self.overall_length.maximum,
            self.overall_length.mean, self.overall_length.std, *enriched, *values,
        )


def _timestamp(micros):
    try:
        return (EPOCH + timedelta(microseconds=micros)).isoformat(timespec="microseconds")
    except OverflowError as exc:
        raise CaptureError("Capture timestamp is outside the supported date range.") from exc


class UnsupportedPacket(Exception):
    """Valid traffic outside the supported feature contract."""


def _ipv6_transport(data):
    if len(data) < 40 or data[0] >> 4 != 6:
        raise dpkt.UnpackError("IPv6 header")
    size = int.from_bytes(data[4:6], "big")
    if size == 0:
        raise UnsupportedPacket("IPv6 empty payload or jumbogram")
    end = 40 + size
    if end > len(data):
        raise dpkt.UnpackError("IPv6 payload length")
    header, offset = data[6], 40
    # Options and routing headers leave transport lengths unchanged. Packets
    # requiring fragment reassembly or IPsec interpretation stay out of scope.
    while header in (0, 43, 60):
        if offset + 2 > end:
            raise dpkt.UnpackError("IPv6 extension header")
        header, length = data[offset], data[offset + 1]
        offset += (length + 1) * 8
        if offset > end:
            raise dpkt.UnpackError("IPv6 extension length")
    if header == 44:
        raise UnsupportedPacket("IPv6 fragment")
    return data[8:24], data[24:40], header, data[offset:end]


def _transport(raw, link):
    if link == 1:
        if len(raw) < 14:
            raise dpkt.NeedData("Ethernet header")
        family = int.from_bytes(raw[12:14], "big")
        offset = 14
        while family in (0x8100, 0x88A8, 0x9100):
            if len(raw) < offset + 4:
                raise dpkt.NeedData("VLAN header")
            family = int.from_bytes(raw[offset + 2:offset + 4], "big")
            offset += 4
    elif link in (113, 276):
        offset = 16 if link == 113 else 20
        if len(raw) < offset:
            raise dpkt.NeedData("Linux cooked header")
        family_start = 14 if link == 113 else 0
        family = int.from_bytes(raw[family_start:family_start + 2], "big")
    elif link in (0, 108):
        if len(raw) < 5:
            raise dpkt.NeedData("Loopback header")
        family = {4: 0x0800, 6: 0x86DD}.get(raw[4] >> 4)
        offset = 4
    elif link in (12, 101, 228, 229):
        family = {4: 0x0800, 6: 0x86DD}.get(raw[0] >> 4) if raw else None
        offset = 0
    else:
        raise UnsupportedPacket(f"Link type {link}")
    data = raw[offset:]
    trailing = 0
    if family == 0x0800:
        ip = dpkt.ip.IP(data)
        if ip.v != 4 or ip.hl < 5 or ip.len < ip.hl * 4 or ip.len > len(data):
            raise dpkt.UnpackError("IPv4 length")
        if ip.offset or ip.mf:
            raise UnsupportedPacket("IPv4 fragment")
        src, dst, protocol = ip.src, ip.dst, ip.p
        payload = data[ip.hl * 4:ip.len]
        # The legacy Ethernet payload counter includes minimum-frame padding.
        if link == 1 and len(raw) == 60:
            trailing = len(data) - ip.len
    elif family == 0x86DD:
        src, dst, protocol, payload = _ipv6_transport(data)
    else:
        raise UnsupportedPacket("Non-IP traffic")

    if protocol == 6:
        transport = dpkt.tcp.TCP(payload)
        header = transport.off * 4
        if not 20 <= header <= len(payload):
            raise dpkt.UnpackError("TCP data offset")
        length, flags = len(payload) - header, transport.flags
    elif protocol == 17:
        transport = dpkt.udp.UDP(payload)
        if not 8 <= transport.ulen <= len(payload):
            raise dpkt.UnpackError("UDP length")
        header, length, flags = 8, transport.ulen - 8, 0
    else:
        raise UnsupportedPacket(f"IP protocol {protocol}")
    return (src, transport.sport), (dst, transport.dport), protocol, length + trailing, length, header, flags, payload


class _HashedReader:
    def __init__(self, stream):
        self.stream = stream
        self.digest = sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.digest.update(data)
        return data

    def tell(self):
        return self.stream.tell()


class PcapExtractor:
    """Bounded extractor using CIC-IDS2017 legacy segmentation conventions."""

    name = EXTRACTOR
    version = EXTRACTOR_VERSION

    def extract(
        self, source: BinaryIO, limits: Limits = Limits(),
        progress: Callable[[int, int], None] | None = None,
        *, stage=None, enriched=False, row_sink=None, timeout_store=None, active_limit=None,
    ) -> Extraction:
        if row_sink is not None and enriched:
            raise ValueError("Streaming row export supports the legacy schema. Enriched context needs ordered flows.")
        if dpkt is None:
            raise CaptureError("The dpkt extractor dependency is missing. Install the project with pip install -r requirements.txt.")
        started = perf_counter()
        source.seek(0, 2)
        size = source.tell()
        if size > limits.max_bytes:
            raise CaptureError(f"Capture exceeds the {limits.max_bytes:,}-byte limit. Use a smaller capture.")
        source.seek(0)
        reader = _HashedReader(source)
        if stage:
            stage("Reading capture", f"{size:,} bytes")
        format_name, packets = records(reader)
        if stage:
            stage("Reconstructing flows", format_name)
        stats = CaptureStats(format_name, size)
        active, expiry, rows = {}, [], []
        timed_out = {} if timeout_store is None else timeout_store
        closed = 0
        first = latest = None

        def unsupported(reason):
            stats.unsupported_packets += 1
            stats.unsupported_reasons[reason] = stats.unsupported_reasons.get(reason, 0) + 1

        def close(flow, reason):
            nonlocal closed
            if closed >= limits.max_flows:
                raise CaptureError(f"Capture exceeds {limits.max_flows:,} flows. Use a smaller capture.")
            stats.singleton_flows += flow.overall_length.count == 1
            stats.zero_duration_flows += flow.last == flow.start
            row = flow.row(reason)
            if row_sink is None:
                rows.append(row)
            else:
                row_sink(row)
            closed += 1

        for index, (timestamp, link, raw, truncated) in enumerate(packets, 1):
            if index > limits.max_packets:
                raise CaptureError(f"Capture exceeds {limits.max_packets:,} packets. Use a smaller capture.")
            stats.packets = index
            if link >= 0:
                name = str(link)
                stats.link_types[name] = stats.link_types.get(name, 0) + 1
            if progress and index % 4096 == 0:
                progress(source.tell(), size)
            if timestamp is not None:
                first = timestamp if first is None else min(first, timestamp)
                if latest is not None and timestamp < latest:
                    stats.out_of_order_packets += 1
                latest = timestamp if latest is None else max(latest, timestamp)
            if truncated:
                stats.truncated_packets += 1
                continue
            if timestamp is None:
                unsupported("Record has no timestamp")
                continue
            try:
                origin, peer, protocol, payload, wire_payload, header, flags, transport = _transport(raw, link)
            except UnsupportedPacket as error:
                unsupported(str(error))
                continue
            except (dpkt.UnpackError, struct.error, ValueError, IndexError):
                stats.malformed_packets += 1
                continue
            stats.supported_packets += 1
            name = "TCP" if protocol == 6 else "UDP"
            stats.packet_protocols[name] = stats.packet_protocols.get(name, 0) + 1
            key = (protocol, *sorted((origin, peer)))
            while expiry and expiry[0][0] < timestamp:
                _, flow_index, expired_key = heappop(expiry)
                old = active.get(expired_key)
                if old is not None and old.first_packet == flow_index:
                    timed_out[expired_key] = (old.origin, old.peer)
                    del active[expired_key]
                    close(old, "timeout")
            flow = active.get(key)
            if flow is None:
                if len(active) + closed >= limits.max_flows:
                    raise CaptureError(f"Capture exceeds {limits.max_flows:,} flows. Use a smaller capture.")
                if active_limit is not None and len(active) >= active_limit:
                    raise CaptureError(f"The offline active-flow limit of {active_limit:,} has been reached.")
                direction = timed_out.pop(key, (origin, peer))
                flow = active[key] = Flow(*direction, protocol, timestamp, index)
                if enriched:
                    flow.first_packet_features = (
                        wire_payload, header, int(bool(flags & dpkt.tcp.TH_SYN)), int(bool(flags & dpkt.tcp.TH_ACK)),
                        int(bool(flags & dpkt.tcp.TH_RST)), *payload_statistics(transport[header:header + wire_payload]),
                    )
                heappush(expiry, (timestamp + FLOW_TIMEOUT_US, index, key))
            if enriched and wire_payload:
                flow.observe_data(transport[header:header + wire_payload], wire_payload)
            flow.add(origin, timestamp, index, payload, wire_payload, header, flags)
            if flags & dpkt.tcp.TH_FIN and flow.overall_length.count > 1:
                close(active.pop(key), "fin")

        for flow in active.values():
            close(flow, "capture_end")
        if first is not None:
            stats.capture_start, stats.capture_end = _timestamp(first), _timestamp(latest)
        if progress:
            progress(size, size)
        if stage:
            stage("Extracting features", f"{closed:,} flow records")
        packet_features = (*PACKET_FEATURES[1:], *DATA_PACKET_FEATURES) if enriched else ()
        frame = pd.DataFrame.from_records(rows, columns=(*METADATA, *packet_features, *FEATURES))
        if not frame.empty:
            frame.sort_values("first_packet", inplace=True, ignore_index=True)
        if enriched:
            frame = with_context(frame)
        stats.extraction_seconds = perf_counter() - started
        return Extraction(frame, stats, reader.digest.hexdigest())
