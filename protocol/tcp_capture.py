"""Read classic PCAP records and extract IPv4 TCP segments on lab interfaces."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
import struct
from typing import BinaryIO, Iterator

MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
         b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}


def extend_contiguous(data: bytearray, offset: int, block: bytes) -> None:
    """Append a TCP block, rejecting gaps and conflicting retransmissions."""
    overlap = min(len(data) - offset, len(block))
    if offset < 0 or overlap < 0 or data[offset:offset + overlap] != block[:overlap]:
        raise ValueError("Gap or conflicting bytes in TCP capture")
    data.extend(block[overlap:])


@dataclass(frozen=True)
class Packet:
    """Public fields from one captured IPv4 TCP segment."""

    number: int
    source: tuple[str, int]
    destination: tuple[str, int]
    sequence: int
    flags: int
    payload: bytes
    truncated: bool


def ipv4_body(link: int, data: bytes) -> bytes:
    """Strip supported link headers, returning only IPv4 packet bytes."""
    if link == 101 or link == 228:  # Raw IP or raw IPv4.
        return data
    if link in (0, 108):  # BSD loopback, including Windows Npcap loopback.
        return data[4:] if data[:4] in (b"\x02\0\0\0", b"\0\0\0\x02") else b""
    if link == 1 and len(data) >= 14:
        offset = 14
        protocol = data[12:14]
        while protocol in (b"\x81\x00", b"\x88\xa8") and len(data) >= offset + 4:
            protocol = data[offset + 2:offset + 4]
            offset += 4
    elif link == 113 and len(data) >= 16:
        offset, protocol = 16, data[14:16]
    elif link == 276 and len(data) >= 20:
        offset, protocol = 20, data[:2]
    else:
        return b""
    return data[offset:] if protocol == b"\x08\x00" else b""


def ipv4_tcp(data: bytes, number: int, truncated: bool) -> Packet | None:
    """Read the TCP header and exclude Ethernet padding from TCP payload."""
    if len(data) < 40 or data[0] >> 4 != 4 or data[9] != 6 or int.from_bytes(data[6:8], "big") & 0x1fff:
        return None
    ip_end = (data[0] & 15) * 4
    if ip_end < 20 or len(data) < ip_end + 20:
        return None
    sport, dport, sequence = struct.unpack_from("!HHI", data, ip_end)
    tcp_end = ip_end + (data[ip_end + 12] >> 4) * 4
    total = int.from_bytes(data[2:4], "big")
    flags = data[ip_end + 13]
    source = (str(IPv4Address(data[12:16])), sport)
    destination = (str(IPv4Address(data[16:20])), dport)
    truncated |= not ip_end + 20 <= tcp_end <= total <= len(data)
    truncated |= bool(data[6] & 0x20)  # IP fragmentation makes this TCP segment incomplete.
    return Packet(number, source, destination, sequence, flags, data[tcp_end:total], truncated)


def packets(stream: BinaryIO, save: BinaryIO | None = None) -> Iterator[Packet]:
    """Read PCAP incrementally, persisting exact headers and complete records if requested."""
    header = stream.read(24)
    order = MAGIC.get(header[:4])
    if len(header) != 24 or order is None:
        raise ValueError("Header PCAP klasik hilang atau tidak valid")
    link = struct.unpack_from(f"{order}I", header, 20)[0] & 0xffff
    if link not in (0, 1, 101, 108, 113, 228, 276):
        raise ValueError(f"Link type PCAP belum didukung ({link})")
    if save:
        save.write(header)
        save.flush()
    number = 0
    while record := stream.read(16):
        if len(record) != 16:
            raise ValueError("INCOMPLETE | header paket PCAP terpotong")
        captured, original = struct.unpack_from(f"{order}II", record, 8)
        if captured > 4 * 1024 * 1024 or captured > original:
            raise ValueError("Panjang paket PCAP tidak valid")
        data = stream.read(captured)
        if len(data) != captured:
            raise ValueError("INCOMPLETE | paket PCAP terpotong")
        if save:
            save.write(record)
            save.write(data)
            save.flush()
        number += 1
        packet = ipv4_tcp(ipv4_body(link, data), number, captured != original)
        if packet:
            yield packet
