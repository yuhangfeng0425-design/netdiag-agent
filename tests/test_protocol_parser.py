"""Known-answer Ethernet captures. Only container fields follow PCAP byte order."""

from dataclasses import dataclass
import json
import os
import random
from pathlib import Path
from struct import pack
import subprocess

import pytest

CLI = Path(__file__).resolve().parents[1] / os.environ.get("PARSER_BIN", "build/packet_parser")
FORMATS = [("<", False), (">", False), ("<", True), (">", True)]
KEYS = (
    "src_mac dst_mac ethertype src_ip dst_ip ip_proto ip_id fragment_offset "
    "more_fragments src_port dst_port tcp_seq tcp_ack tcp_flags tcp_payload_len "
    "icmp_type icmp_code"
).split()
MAC = {"src_mac": "02:aa:bb:cc:dd:ee", "dst_mac": "00:11:22:33:44:55"}
ETH = {**MAC, "ethertype": 2048}
IP = {**ETH, "src_ip": "192.0.2.1", "dst_ip": "198.51.100.254", "ip_id": 43981,
      "ip_proto": 253, "fragment_offset": 0, "more_fragments": False}
MARKER = b"PRIVATE_SYNTHETIC_PAYLOAD"
FCS = b"\xfa\xfb\xfc\xfd"
FCS4 = 0x24000001
Fields = dict[str, object]


def ethernet(kind: int) -> bytes:
    return bytes.fromhex("00112233445502aabbccddee") + pack("!H", kind)


def frame(body: bytes = b"", *, proto: int = 253, flags: int = 0,
          options: bytes = b"", first: int | None = None,
          total: int | None = None) -> bytes:
    if first is None:
        first = 0x45 + len(options) // 4
    if total is None:
        total = 20 + len(options) + len(body)
    base = pack("!BBHHHBBHII", first, 0, total, 0xABCD, flags, 64, proto, 0,
                0xC0000201, 0xC63364FE)
    return ethernet(0x0800) + base + options + body


@dataclass(frozen=True)
class Case:
    name: str
    wire: bytes
    status: str
    fields: Fields
    capture: int | None = None
    link: int = 1


def network_cases() -> list[Case]:
    base = frame()
    opts = frame(options=b"\x01\x01\x00\x00")
    return [
        Case("minimal", base, "unsupported", IP),
        Case("ip-options", opts, "unsupported", IP),
        Case("max-ihl", frame(options=bytes(40)), "unsupported", IP),
        Case("padding", base + MARKER, "unsupported", IP),
        Case("short-wire", base[:13], "malformed", {}),
        Case("short-ip-wire", base[:33], "malformed", ETH),
        *[Case(f"eth-cut-{n}", base, "truncated", {}, n) for n in range(14)],
        *[Case(f"ip-cut-{n}", base, "truncated", ETH, 14+n) for n in range(20)],
        *[Case(f"opts-cut-{n}", opts, "truncated", IP, 34+n) for n in range(4)],
        Case("wrong-version", frame(first=0x65), "malformed", ETH),
        Case("bad-ihl", frame(first=0x44), "malformed", ETH),
        Case("bad-ihl-cut", frame(first=0x44), "malformed", ETH, 15),
        Case("zero-total", frame(total=0), "malformed", ETH),
        Case("total-under-ihl", frame(total=22, options=bytes(4)), "malformed", ETH),
        Case("over-wire", frame(total=21), "malformed", IP),
        Case("over-capture", frame(MARKER), "truncated", IP, 34),
        Case("df", frame(flags=0x4000), "unsupported", IP),
        *[Case(f"fragment-{bits}", frame(bytes(8), flags=bits),
               "malformed" if bits == 8191 else "unsupported",
               {**IP, "fragment_offset": offset, "more_fragments": more})
          for bits, offset, more in [(0x2000, 0, True), (0x2002, 16, True),
                                     (2, 16, False), (8191, 65528, False)]],
        *[Case(f"ethertype-{kind}", ethernet(kind) + MARKER, "unsupported",
               {**MAC, "ethertype": kind})
          for kind in [1536, 0x0806, 0x86DD, 0x8100, 0x88A8, 0xFFFF]],
        *[Case(f"length-{n}", ethernet(n) + bytes(1500), "unsupported", MAC)
          for n in [0, 1500, 1501, 1535]],
        Case("fcs-none", base, "unsupported", IP, link=0x04000001),
        Case("fcs-unknown", base, "unsupported", IP, link=0x20000001),
        *[Case(f"fcs-kept-{n}", base + FCS, "unsupported", IP, 34+n, FCS4)
          for n in range(5)],
        Case("fcs-short-ip", base + FCS, "truncated", ETH, 33, FCS4),
        Case("fcs-not-ip", frame(total=24) + FCS, "malformed", IP, link=FCS4),
        Case("fcs-too-long", bytes(3), "malformed", {}, link=FCS4),
        Case("fcs-unusual", base + bytes(2), "malformed", {}, link=0x14000001),
        Case("fcs-max", base + bytes(30), "malformed", {}, link=0xF4000001),
    ]


def verify(tmp_path: Path, cases: list[Case], order: str = "<", nano: bool = False) -> None:
    path = tmp_path / "synthetic.pcap"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    expected = []
    with path.open("wb") as stream:
        snaplen = max(65535, max(len(c.wire) for c in cases))
        stream.write(pack(order+"IHHIIII", magic, 2, 4, 0, 0, snaplen, cases[0].link))
        for i, case in enumerate(cases, 1):
            assert case.link == cases[0].link
            captured = case.wire[:case.capture]
            stream.write(pack(order+"IIII", 1, 42, len(captured), len(case.wire)))
            stream.write(captured)
            expected.append({
                "schema_version": 1, "packet_id": i,
                "ts_ns": 1000000042 if nano else 1000042000,
                "captured_len": len(captured), "original_len": len(case.wire),
                **dict.fromkeys(KEYS), **case.fields, "parse_status": case.status,
            })
    result = subprocess.run([str(CLI), "--input", str(path)], capture_output=True,
                            timeout=10, check=True)
    assert result.stderr == b""
    assert MARKER not in result.stdout
    lines = result.stdout.split(b"\n")
    assert lines.pop() == b"" and len(lines) == len(expected)
    for case, line, target in zip(cases, lines, expected, strict=True):
        pairs = json.loads(line, object_pairs_hook=list)
        assert len(pairs) == len(target) == 23
        actual = dict(pairs)
        assert actual == target, case.name
        for key, value in target.items():
            assert type(actual[key]) is type(value), (case.name, key)


@pytest.mark.parametrize("case", network_cases(), ids=lambda c: c.name)
def test_network(tmp_path: Path, case: Case) -> None:
    verify(tmp_path, [case])


@pytest.mark.parametrize(("order", "nano"), FORMATS)
def test_network_mixed(tmp_path: Path, order: str, nano: bool) -> None:
    verify(tmp_path, [c for c in network_cases() if c.link == 1], order, nano)


PORTS = {"src_port": 12345, "dst_port": 443}
TCP = {**IP, "ip_proto": 6}
UDP = {**IP, "ip_proto": 17}
ICMP = {**IP, "ip_proto": 1}
SEGMENT = {**TCP, **PORTS, "tcp_seq": 4294967295, "tcp_ack": 0, "tcp_flags": 2}
DATAGRAM = {**UDP, **PORTS}
ECHO = {**ICMP, "icmp_type": 8, "icmp_code": 0}


def tcp(*, control: int = 0x5002, seq: int = 0xFFFFFFFF, ack: int = 0) -> bytes:
    return pack("!HHIIHHHH", 12345, 443, seq, ack, control, 4096, 0, 0)


def udp(size: int = 8) -> bytes:
    return pack("!HHHH", 12345, 443, size, 0)


def transport_cases() -> list[Case]:
    base = frame(tcp(), proto=6)
    options = tcp(control=0x6012) + b"\x02\x04\x05\xb4"
    with_opts = frame(options + b"abc", proto=6, options=b"\x01\x01\x00\x00")
    echo = bytes.fromhex("080000001234abcd")
    no_payload = {**SEGMENT, "tcp_payload_len": 0}
    cases = [
        Case("tcp-syn", base, "ok", no_payload),
        *[Case(f"flags-{mask}", frame(tcp(control=0x5000 | mask), proto=6), "ok",
               {**no_payload, "tcp_flags": mask})
          for mask in (0, 1, 4, 16, 17, 18, 24, 0xC2, 0x100, 0x1FF)],
        Case("reserved-flags", frame(tcp(control=0x5E10), proto=6),
             "ok", {**no_payload, "tcp_flags": 16}),
        Case("seq-ack", frame(tcp(seq=0, ack=0xFFFFFFFF, control=0x5010), proto=6),
             "ok", {**no_payload, "tcp_seq": 0, "tcp_ack": 4294967295, "tcp_flags": 16}),
        Case("seq-byte-order", frame(tcp(seq=0x01020304, ack=0x89ABCDEF,
                                          control=0x5010), proto=6),
             "ok", {**no_payload, "tcp_seq": 16909060, "tcp_ack": 2309737967,
                    "tcp_flags": 16}),
        Case("max-ip", frame(tcp() + bytes(65495), proto=6),
             "ok", {**SEGMENT, "tcp_payload_len": 65495}),
        Case("tcp-data", frame(tcp() + MARKER, proto=6), "ok",
             {**SEGMENT, "tcp_payload_len": 25}),
        Case("both-options", with_opts, "ok",
             {**SEGMENT, "tcp_flags": 18, "tcp_payload_len": 3}),
        Case("max-offset", frame(tcp(control=0xF002) + bytes(40), proto=6),
             "ok", no_payload),
        Case("tcp-too-short", frame(tcp()[:19], proto=6) + MARKER, "malformed", TCP),
        Case("offset-small", frame(tcp(control=0x4002), proto=6), "malformed", TCP),
        Case("offset-large", frame(options[:20], proto=6) + MARKER, "malformed", TCP),
        Case("offset-large-cut", frame(options[:20], proto=6), "malformed", TCP, 47),
        *[Case(f"tcp-cut-{n}", base, "truncated", TCP, 34+n) for n in range(20)],
        *[Case(f"tcp-opts-cut-{n}", with_opts, "truncated", TCP, 58+n)
          for n in range(4)],
        Case("tcp-data-cut", frame(tcp() + MARKER, proto=6), "truncated", SEGMENT, 55),
        Case("tcp-padding", base + MARKER, "ok", no_payload),
        Case("tcp-fcs", base + MARKER + FCS, "ok", no_payload, link=FCS4),
        Case("data-padding-fcs", frame(tcp() + b"abc", proto=6) + MARKER + FCS,
             "ok", {**SEGMENT, "tcp_payload_len": 3}, link=FCS4),
        Case("data-padding-cut", frame(tcp() + b"abc", proto=6) + MARKER + FCS,
             "ok", {**SEGMENT, "tcp_payload_len": 3}, 57, FCS4),
        Case("tcp-fcs-cut", base + FCS, "ok", no_payload, 55, FCS4),
        Case("tcp-fcs-short", base + FCS, "truncated", TCP, 53, FCS4),
        Case("tcp-cross-fcs", frame(tcp()[:16], proto=6, total=40) + FCS,
             "malformed", TCP, link=FCS4),
        Case("udp-min", frame(udp(), proto=17), "ok", DATAGRAM),
        Case("udp-padding", frame(udp(), proto=17) + MARKER, "ok", DATAGRAM),
        Case("udp-data", frame(udp(33) + MARKER, proto=17), "ok", DATAGRAM),
        Case("udp-ports", frame(pack("!HHHH", 0, 65535, 8, 0), proto=17),
             "ok", {**UDP, "src_port": 0, "dst_port": 65535}),
        Case("udp-header-short", frame(udp()[:7], proto=17) + MARKER, "malformed", UDP),
        *[Case(f"udp-length-{n}", frame(udp(n), proto=17) + MARKER, "malformed", UDP)
          for n in (0, 7, 9, 65535)],
        Case("udp-ip-extra", frame(udp() + b"X", proto=17), "unsupported", UDP),
        Case("udp-invalid-cut", frame(udp(7), proto=17), "malformed", UDP, 40),
        *[Case(f"udp-cut-{n}", frame(udp(), proto=17), "truncated", UDP, 34+n)
          for n in range(8)],
        Case("udp-data-cut", frame(udp(33) + MARKER, proto=17),
             "truncated", DATAGRAM, 43),
        Case("echo", frame(echo, proto=1), "ok", ECHO),
        Case("icmp-error", frame(b"\x03\x03" + bytes(6) + base[14:], proto=1),
             "ok", {**ICMP, "icmp_type": 3, "icmp_code": 3}),
        Case("icmp-short", frame(echo[:7], proto=1) + MARKER, "malformed", ICMP),
        *[Case(f"icmp-cut-{n}", frame(echo, proto=1), "truncated", ICMP, 34+n)
          for n in range(8)],
        Case("icmp-body-cut", frame(echo + MARKER, proto=1), "truncated", ECHO, 42),
        Case("ip-unknown", frame(tcp(), proto=47), "unsupported", {**IP, "ip_proto": 47}),
        Case("tcp-df", frame(tcp(), proto=6, flags=0x4000), "ok", no_payload),
        Case("fragment-cut", frame(bytes(24), proto=6, flags=0x2000), "truncated",
             {**TCP, "more_fragments": True}, 36),
    ]
    for proto, body in [(6, tcp() + bytes(4)), (17, udp(100)), (1, echo)]:
        for bits, offset, more in [(0x2000, 0, True), (0x2003, 24, True), (6, 48, False)]:
            cases.append(Case(f"fragment-{proto}-{bits}", frame(body, proto=proto, flags=bits),
                              "unsupported", {**IP, "ip_proto": proto,
                                              "fragment_offset": offset, "more_fragments": more}))
    return cases


@pytest.mark.parametrize("case", transport_cases(), ids=lambda c: c.name)
def test_transport(tmp_path: Path, case: Case) -> None:
    verify(tmp_path, [case])


@pytest.mark.parametrize(("order", "nano"), FORMATS)
def test_transport_mixed(tmp_path: Path, order: str, nano: bool) -> None:
    verify(tmp_path, [c for c in transport_cases() if c.link == 1], order, nano)


def review_cases() -> list[Case]:
    return [
        Case("F01-reserved", frame(tcp(), proto=6, flags=0x8000), "malformed", TCP),
        Case("F01-short", frame(tcp(), proto=6, flags=0x8000), "malformed", ETH, 22),
        Case("F01-flag-byte", frame(tcp(), proto=6, flags=0x8000), "malformed", ETH, 21),
        Case("F01-unseen", frame(tcp(), proto=6, flags=0x8000), "truncated", ETH, 20),
        Case("F02-nine", frame(bytes(9), flags=0x2000), "malformed",
             {**IP, "more_fragments": True}),
        Case("F02-middle", frame(bytes(9), flags=0x2001), "malformed",
             {**IP, "more_fragments": True, "fragment_offset": 8}, 35),
        Case("F02-tail", frame(bytes(9), flags=1), "unsupported", {**IP, "fragment_offset": 8}),
        Case("F02-options", frame(bytes(8), flags=0x2000, options=bytes(4)),
             "unsupported", {**IP, "more_fragments": True}),
        # 8189 * 8 + 20 + 3 = 65535. Adding one more byte exceeds the limit.
        Case("F03-last", frame(bytes(3), flags=8189), "unsupported",
             {**IP, "fragment_offset": 65512}),
        Case("F03-over", frame(bytes(4), flags=8189), "malformed",
             {**IP, "fragment_offset": 65512}),
        Case("F03-middle", frame(bytes(8), flags=0x2000 | 8188), "unsupported",
             {**IP, "fragment_offset": 65504, "more_fragments": True}),
        Case("F03-options", frame(bytes(8), flags=8188, options=bytes(4)),
             "malformed", {**IP, "fragment_offset": 65504}),
        Case("F03-max-offset", frame(b"x", flags=8191), "malformed",
             {**IP, "fragment_offset": 65528}),
        Case("F04-df-mf", frame(bytes(8), flags=0x6000), "unsupported",
             {**IP, "more_fragments": True}),
        Case("F04-df-offset", frame(tcp(), proto=6, flags=0x4001), "unsupported",
             {**TCP, "fragment_offset": 8}),
        Case("F04-df-mf-offset", frame(bytes(8), flags=0x6001), "unsupported",
             {**IP, "more_fragments": True, "fragment_offset": 8}),
        Case("F04-df-bad-alignment", frame(bytes(9), flags=0x6000), "malformed",
             {**IP, "more_fragments": True}),
        Case("F05-surplus", frame(udp(10) + b"ab" + bytes(4), proto=17), "unsupported", UDP),
        *[Case(f"F05-surplus-cut-{n}", frame(udp() + bytes(4), proto=17),
               "truncated", UDP, 34+n) for n in (5, 6, 7, 8, 11)],
        Case("F05-too-long-cut", frame(udp(9), proto=17), "malformed", UDP, 40),
        Case("F05-too-short", frame(udp(7) + bytes(8), proto=17), "malformed", UDP),
        Case("F05-exact", frame(udp(10) + b"ab", proto=17), "ok", DATAGRAM),
    ]


@pytest.mark.parametrize("case", review_cases(), ids=lambda c: c.name)
def test_review(tmp_path: Path, case: Case) -> None:
    verify(tmp_path, [case])


@pytest.mark.parametrize(("order", "nano"), FORMATS)
def test_random_boundaries(tmp_path: Path, order: str, nano: bool) -> None:
    # Fixed PCAP envelopes, varying arbitrary frame bytes and mutated IP/L4 headers.
    rng = random.Random(0x5160 + FORMATS.index((order, nano)))
    path = tmp_path / "random.pcap"
    lengths = []
    with path.open("wb") as stream:
        magic = 0xA1B23C4D if nano else 0xA1B2C3D4
        stream.write(pack(order+"IHHIIII", magic, 2, 4, 0, 0, 65535, 1))
        for i in range(2500):
            data = rng.randbytes(rng.randrange(257))
            if i % 4 == 1:
                data = ethernet(2048) + data
            elif i % 4 > 1:
                data = frame(data, proto=rng.choice([1, 6, 17]),
                             flags=rng.randrange(65536) if i % 4 == 2 else 0)
            cap = rng.randrange(len(data)+1) if i % 3 else len(data)
            lengths.append((cap, len(data)))
            stream.write(pack(order+"IIII", i, 0, cap, len(data)) + data[:cap])
    run = subprocess.run([str(CLI), "--input", str(path)], capture_output=True,
                         timeout=15, check=True)
    assert not run.stderr
    lines = run.stdout.splitlines()
    assert len(lines) == len(lengths)
    for i, (line, sizes) in enumerate(zip(lines, lengths, strict=True)):
        row = json.loads(line)
        assert set(row) == set(KEYS) | {"schema_version", "packet_id", "ts_ns",
                                         "captured_len", "original_len", "parse_status"}
        assert (row["schema_version"], row["packet_id"], row["ts_ns"]) == (1, i+1, i*10**9)
        assert (row["captured_len"], row["original_len"]) == sizes
        assert row["parse_status"] in {"ok", "truncated", "malformed", "unsupported"}
        if row["more_fragments"] or row["fragment_offset"]:
            assert all(row[k] is None for k in KEYS[9:])
