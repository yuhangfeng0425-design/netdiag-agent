"""Synthetic Ethernet/IPv4 frames in little-endian nanosecond PCAP records."""

from collections.abc import Iterable
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack

from analyzer import Capture, ParserLimits, load_capture
from scripts.generate_pcap_fixtures import header

A = "10.0.0.2"
B = "10.0.0.10"


def frame(*, reverse: bool = False, src: str = A, dst: str = B,
          sport: int = 1000, dport: int = 80, protocol: int = 6,
          flags: int = 16, seq: int = 10, ack: int = 20, data: int = 0,
          fragment: int = 0, icmp_type: int = 8, code: int = 0,
          udp_length: int | None = None, cut: int = 0, padding: int = 0,
          ts: int = 0) -> bytes:
    if reverse:
        src, dst, sport, dport = dst, src, dport, sport
    if protocol == 6:
        transport = pack("!HHIIHHHH", sport, dport, seq, ack, 0x5000 | flags, 4096, 0, 0)
    elif protocol == 17:
        length = 8 + data if udp_length is None else udp_length
        transport = pack("!HHHH", sport, dport, length, 0)
    else:
        transport = pack("!BBHI", icmp_type, code, 0, 0)
    body = transport + bytes(data)
    ip = pack("!BBHHHBBHII", 0x45, 0, 20 + len(body), 1, fragment, 64, protocol,
              0, int(IPv4Address(src)), int(IPv4Address(dst)))
    wire = bytes.fromhex("00112233445502aabbccddee0800") + ip + body + bytes(padding)
    captured = len(wire) - cut
    assert 0 <= captured <= len(wire)
    return pack("<IIII", *divmod(ts, 10**9), captured, len(wire)) + wire[:captured]


def read_frames(path: Path, records: Iterable[bytes]) -> Capture:
    with path.open("wb") as stream:
        stream.write(header(magic=0xA1B23C4D))
        stream.writelines(records)
    return load_capture(path, limits=ParserLimits())


def many_frames(count: int, distinct: bool) -> Iterable[bytes]:
    if distinct:
        for i in range(count):
            yield frame(sport=i % 65536, dport=i // 65536, ts=i)
    else:
        record = frame()
        for _ in range(count):
            yield record
