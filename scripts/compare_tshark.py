"""Offline differential check on internally generated Ethernet captures only."""

from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from ipaddress import IPv4Address
import json
from pathlib import Path
from struct import pack, unpack
import subprocess
from tempfile import TemporaryDirectory
import zlib

ROOT = Path(__file__).resolve().parents[1]
ADDR = bytes.fromhex("c0000201c6336402")
BASE = {
    "packet_id": "frame.number", "ts_ns": "frame.time_epoch",
    "captured_len": "frame.cap_len", "original_len": "frame.len",
    "dst_mac": "eth.dst", "src_mac": "eth.src", "ethertype": "eth.type",
    "src_ip": "ip.src", "dst_ip": "ip.dst", "ip_proto": "ip.proto",
    "ip_id": "ip.id", "fragment_offset": "ip.frag_offset", "more_fragments": "ip.flags.mf",
}
TCP = {"src_port": "tcp.srcport", "dst_port": "tcp.dstport", "tcp_seq": "tcp.seq_raw",
       "tcp_ack": "tcp.ack_raw", "tcp_flags": "tcp.flags", "tcp_payload_len": "tcp.len"}
UDP = {"src_port": "udp.srcport", "dst_port": "udp.dstport"}
ICMP = {"icmp_type": "icmp.type", "icmp_code": "icmp.code"}
FIELDS = [*BASE.values(), *TCP.values(), *UDP.values(), *ICMP.values(), "eth.fcs"]
TRANSPORT = set(TCP) | set(ICMP)


def checksum(data: bytes) -> int:
    """Generate valid fixture headers, independently of the C reader."""
    data += bytes(len(data) % 2)
    value = sum(unpack(f"!{len(data)//2}H", data))
    while value > 65535:
        value = (value & 65535) + (value >> 16)
    return value ^ 65535


def segment(proto: int, data: bytes, position: int) -> bytes:
    pseudo = ADDR + pack("!BBH", 0, proto, len(data)) if proto != 1 else b""
    return data[:position] + pack("!H", checksum(pseudo + data)) + data[position+2:]


def ethernet(proto: int, body: bytes, ident: int, frag: int = 0,
             options: bytes = b"") -> bytes:
    ip = pack("!BBHHHBBH", 0x45 + len(options)//4, 0, 20 + len(options) + len(body),
              ident, frag, 64, proto, 0) + ADDR + options
    ip = ip[:10] + pack("!H", checksum(ip)) + ip[12:]
    return (bytes.fromhex("0200000000020200000000010800") + ip + body).ljust(60, b"\0")


@dataclass(frozen=True)
class Sample:
    name: str
    wire: bytes
    fields: dict[str, str]
    status: str = "ok"
    cap: int | None = None


def samples() -> list[Sample]:
    def tcp(control: int, suffix: bytes) -> bytes:
        data = pack("!HHIIHHHH", 51001, 51002, 0x89ABCDEF, 0x12345678,
                    control, 32768, 0, 0) + suffix
        return segment(6, data, 16)

    def udp(data: bytes) -> bytes:
        return segment(17, pack("!HHHH", 51003, 51004, 8 + len(data), 0) + data, 6)

    payload = bytes(range(32))
    stream = tcp(0x5018, payload)
    echo = segment(1, pack("!BBHHH", 8, 0, 0, 123, 42) + payload, 2)
    whole = udp(payload[:24])
    return [
        Sample("tcp-padded", ethernet(6, tcp(0x5010, b""), 1), TCP),
        Sample("tcp-data", ethernet(6, stream, 2), TCP),
        Sample("ip-tcp-options", ethernet(6, tcp(0x6012, bytes.fromhex("020405b4")),
                                           3, options=bytes.fromhex("01010000")), TCP),
        Sample("udp", ethernet(17, udp(payload), 4), UDP),
        Sample("udp-padded", ethernet(17, udp(b""), 5), UDP),
        Sample("icmp", ethernet(1, echo, 6), ICMP),
        Sample("first", ethernet(17, whole[:16], 7, 0x2000), {}, "unsupported"),
        Sample("middle", ethernet(17, whole[16:24], 7, 0x2002), {}, "unsupported"),
        Sample("last", ethernet(17, whole[24:], 7, 3), {}, "unsupported"),
        Sample("tcp-data-cut", ethernet(6, stream, 8), TCP, "truncated", 58),
        Sample("tcp-header-cut", ethernet(6, stream, 9), {}, "truncated", 44),
    ]


def generate(path: Path, order: str, nano: bool, fcs: bool, cases: list[Sample]) -> None:
    with path.open("wb") as out:
        out.write(pack(order+"IHHIIII", 0xA1B23C4D if nano else 0xA1B2C3D4,
                       2, 4, 0, 0, 65535, 0x24000001 if fcs else 1))
        for n, sample in enumerate(cases):
            wire = sample.wire
            if fcs:
                wire += pack("<I", zlib.crc32(wire))
            data = wire[:sample.cap]
            out.write(pack(order+"IIII", 1700000000, (123456789 if nano else 123456) + n,
                           len(data), len(wire)))
            out.write(data)


def run(args: list[str]) -> str:
    result = subprocess.run(args, capture_output=True, text=True, timeout=15, check=True)
    if result.stderr:
        raise RuntimeError(result.stderr)
    return result.stdout


def normalize(key: str, value: str, offset_scale: int) -> str | bool | int:
    if key.endswith("_mac"):
        return value.lower()
    if key.endswith("_ip"):
        return str(IPv4Address(value))
    if key == "ts_ns":
        return int(Decimal(value) * 10**9)
    if key == "more_fragments":
        return {"true": True, "false": False, "1": True, "0": False}[value.lower()]
    number = int(value, 0)
    if key == "fragment_offset":
        return number * offset_scale
    if key == "tcp_flags":
        return number & 0x1FF
    return number


def main() -> int:
    cases = samples()
    compared: Counter[str] = Counter()
    matched: Counter[str] = Counter()
    excluded: Counter[str] = Counter()
    failures = []
    formats = []
    options = ["-n", "-o", "ip.defragment:FALSE", "-o", "tcp.relative_sequence_numbers:FALSE",
               "-T", "fields", "-E", "occurrence=f"]
    for field in FIELDS:
        options.extend(["-e", field])
    with TemporaryDirectory() as directory:
        path = Path(directory) / "generated.pcap"
        for order in ("<", ">"):
            for nano in (False, True):
                for fcs in (False, True):
                    label = ("le" if order == "<" else "be") + ("-ns" if nano else "-us")
                    label += "-fcs" if fcs else "-plain"
                    generate(path, order, nano, fcs, cases)
                    lines = run(["tshark", "-r", str(path), *options]).splitlines()
                    refs = [dict(zip(FIELDS, line.split("\t"), strict=True)) for line in lines]
                    rows = run([str(ROOT / "build/packet_parser"), "--input", str(path)])
                    parsed = [json.loads(line) for line in rows.splitlines()]
                    # Known middle fragment starts at byte 16. Versions can expose
                    # the encoded units or bytes. Never infer units from the CLI.
                    middle = next(i for i, case in enumerate(cases) if case.name == "middle")
                    scale = {2: 8, 16: 1}[int(refs[middle]["ip.frag_offset"])]
                    formats.append({"format": label, "offset_scale": scale})
                    for case, ref, row in zip(cases, refs, parsed, strict=True):
                        bad = []
                        mapping = {**BASE, **case.fields}
                        excluded["project_schema_and_status"] += 2
                        if len(row) != 23 or row["schema_version"] != 1 or row["parse_status"] != case.status:
                            bad.append("schema/status")
                        if fcs and case.cap is None and not ref["eth.fcs"]:
                            bad.append("reference-fcs")
                        for key in sorted(TRANSPORT - mapping.keys()):
                            if row[key] is not None:
                                bad.append(key)
                            if case.status == "unsupported" and key in UDP:
                                excluded["fragment_ports"] += 1
                            elif case.name == "tcp-header-cut" and key in TCP:
                                excluded["incomplete_tcp_header"] += 1
                            else:
                                excluded["not_applicable"] += 1
                        for key, field in mapping.items():
                            if case.status == "truncated" and key == "tcp_payload_len":
                                excluded["truncated_tcp_payload_length"] += 1
                                if row[key] is not None:
                                    bad.append(key)
                                continue
                            compared[key] += 1
                            if not ref[field]:
                                bad.append("missing-reference:" + field)
                                continue
                            expected = normalize(key, ref[field], scale)
                            if type(row[key]) is type(expected) and row[key] == expected:
                                matched[key] += 1
                            else:
                                bad.append(key)
                        if bad:
                            failures.append({"format": label, "sample": case.name, "fields": bad})
    total = compared.total()
    records = len(cases) * len(formats)
    if total + excluded.total() != records * 23:
        raise RuntimeError("comparison accounting error")
    print(json.dumps({
        "tshark": run(["tshark", "--version"]).splitlines()[0],
        "formats": formats, "samples": [case.name for case in cases],
        "records": records, "compared": total, "matched": matched.total(),
        "percent": round(100 * matched.total() / total, 6),
        "by_field": {key: {"compared": n, "matched": matched[key]} for key, n in compared.items()},
        "excluded": excluded, "failures": failures,
    }, indent=2))
    return int(bool(failures) or matched != compared)


if __name__ == "__main__":
    raise SystemExit(main())
