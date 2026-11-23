"""Read bounded packet records without executing or retaining packet content."""

import struct
from typing import BinaryIO

MAX_BLOCK_BYTES = 16 * 1024 * 1024
PCAP = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1000_000_000),
}
SECTION = b"\x0a\x0d\x0d\x0a"


class CaptureError(ValueError):
    """A capture could not be read safely."""


def _read(source: BinaryIO, size: int, description: str) -> bytes:
    data = source.read(size)
    if len(data) != size:
        raise CaptureError(f"Truncated {description} at byte {source.tell()}.")
    return data


def _pcap_header(source, endian):
    major, minor, _, _, snaplen, network = struct.unpack(
        endian + "HHIIII", _read(source, 20, "PCAP header")
    )
    if (major, minor) != (2, 4) or snaplen == 0:
        raise CaptureError("Unsupported PCAP version or invalid snapshot length.")
    return snaplen, network & 0xFFFF


def _pcap_records(source, magic):
    endian, resolution = PCAP[magic]
    snaplen, link = _pcap_header(source, endian)
    while header := source.read(16):
        if len(header) != 16:
            raise CaptureError(f"Truncated PCAP record header at byte {source.tell()}.")
        seconds, fraction, captured, original = struct.unpack(endian + "IIII", header)
        if captured > min(snaplen, original, MAX_BLOCK_BYTES) or fraction >= resolution:
            raise CaptureError(f"Invalid PCAP record header at byte {source.tell()}.")
        packet = _read(source, captured, "PCAP packet record")
        micros = seconds * 1_000_000 + fraction * 1_000_000 // resolution
        yield micros, link, packet, captured < original


def _ng_options(block, endian):
    while len(block) >= 4:
        code, count = struct.unpack_from(endian + "HH", block)
        if code == 0:
            return
        next_offset = 4 + ((count + 3) & ~3)
        if next_offset > len(block):
            raise CaptureError("Invalid PCAPNG interface option.")
        yield code, block[4:4 + count]
        block = block[next_offset:]


def _ng_records(source, block_type):
    endian = "<"
    interfaces = []
    while block_type:
        if len(block_type) != 4:
            raise CaptureError("Truncated PCAPNG block type.")
        raw_length = _read(source, 4, "PCAPNG block length")
        prefix = b""
        if block_type == SECTION:
            prefix = _read(source, 4, "PCAPNG byte-order magic")
            if prefix not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise CaptureError("Invalid PCAPNG byte order.")
            endian = "<" if prefix[0] == 0x4D else ">"
        length, = struct.unpack(endian + "I", raw_length)
        if not 12 + len(prefix) <= length <= MAX_BLOCK_BYTES or length % 4:
            raise CaptureError("Invalid or oversized PCAPNG block.")
        content = prefix + _read(source, length - 12 - len(prefix), "PCAPNG block")
        if _read(source, 4, "PCAPNG trailer") != raw_length:
            raise CaptureError("PCAPNG block lengths disagree.")
        kind, = struct.unpack(endian + "I", block_type)
        if kind == 0x0A0D0D0A:
            if len(content) < 16 or struct.unpack_from(endian + "H", content, 4)[0] != 1:
                raise CaptureError("Unsupported PCAPNG section version.")
            interfaces.clear()
        elif kind == 1:
            if len(content) < 8:
                raise CaptureError("Incomplete PCAPNG interface descriptor.")
            link, _, snaplen = struct.unpack_from(endian + "HHI", content)
            resolution, offset = 1_000_000, 0
            for code, value in _ng_options(content[8:], endian):
                if code == 9 and len(value) == 1:
                    resolution = (2 if value[0] & 128 else 10) ** (value[0] & 127)
                if code == 14 and len(value) == 8:
                    offset, = struct.unpack(endian + "q", value)
            interfaces.append((link, snaplen, resolution, offset))
        elif kind in (2, 6):
            if len(content) < 20:
                raise CaptureError("Incomplete PCAPNG packet block.")
            if kind == 2:
                interface, _, high, low, captured, original = struct.unpack_from(
                    endian + "HHIIII", content
                )
            else:
                interface, high, low, captured, original = struct.unpack_from(
                    endian + "IIIII", content
                )
            if interface >= len(interfaces):
                raise CaptureError("PCAPNG packet references an unknown interface.")
            link, snaplen, resolution, offset = interfaces[interface]
            if captured > min(original, snaplen or original) or 20 + ((captured + 3) & ~3) > len(content):
                raise CaptureError("Invalid PCAPNG captured length.")
            micros = ((high << 32) + low) * 1_000_000 // resolution + offset * 1_000_000
            yield micros, link, content[20:20 + captured], captured < original
        elif kind == 3:
            # Simple Packet Blocks do not carry a timestamp.
            if len(content) < 4:
                raise CaptureError("Incomplete PCAPNG simple packet block.")
            yield None, -1, b"", False
        block_type = source.read(4)


def records(source: BinaryIO):
    magic = source.read(4)
    if magic in PCAP:
        return "PCAP", _pcap_records(source, magic)
    if magic == SECTION:
        return "PCAPNG", _ng_records(source, magic)
    if not magic:
        raise CaptureError("The file is empty. Select a capture containing packets.")
    raise CaptureError("Unrecognized capture header. Use a valid PCAP or PCAPNG.")


def trim_pcap_prefix(source: BinaryIO, target: BinaryIO) -> int:
    """Copy complete records from a classic PCAP prefix ending mid-record."""
    magic = source.read(4)
    if magic not in PCAP:
        raise CaptureError("Prefix trimming requires a classic PCAP.")
    endian, resolution = PCAP[magic]
    snaplen, _ = _pcap_header(source, endian)
    source.seek(0)
    target.write(source.read(24))
    count = 0
    while len(header := source.read(16)) == 16:
        _, fraction, size, original = struct.unpack(endian + "IIII", header)
        if size > min(snaplen, original, MAX_BLOCK_BYTES) or fraction >= resolution:
            raise CaptureError(f"Invalid prefix record at byte {source.tell()}.")
        frame = source.read(size)
        if len(frame) != size:
            break
        target.write(header)
        target.write(frame)
        count += 1
    return count


def trim_capture_prefix(source: BinaryIO, target: BinaryIO) -> int:
    """Copy complete classic PCAP records or PCAPNG blocks from a byte prefix."""
    magic = source.read(4)
    source.seek(0)
    if magic in PCAP:
        return trim_pcap_prefix(source, target)
    if magic != SECTION:
        raise CaptureError("Unrecognized capture prefix.")
    endian = "<"
    count = 0
    while len(header := source.read(8)) == 8:
        if header[:4] == SECTION:
            prefix = source.read(4)
            if len(prefix) < 4:
                break
            if prefix not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise CaptureError("Invalid PCAPNG byte order in prefix.")
            endian = "<" if prefix[0] == 0x4D else ">"
        else:
            prefix = b""
        kind, length = struct.unpack(endian + "II", header)
        if not 12 + len(prefix) <= length <= MAX_BLOCK_BYTES or length % 4:
            raise CaptureError("Invalid PCAPNG block in prefix.")
        body = source.read(length - 8 - len(prefix))
        if len(body) < length - 8 - len(prefix):
            break
        if body[-4:] != header[4:8]:
            raise CaptureError("Mismatched PCAPNG block length in prefix.")
        target.write(header + prefix + body)
        count += kind in (2, 3, 6)
    return count
