"""Independent labels for the complete PCAP -> S1 CLI -> S2.1 -> S2.2 path."""

from dataclasses import FrozenInstanceError, asdict, replace
from pathlib import Path
from struct import pack

import pytest

from analyzer import (
    Capture, EvidenceIndex, PacketRecord, ParserLimits, build_evidence_index,
    classify_packet, load_capture,
)
from scripts.generate_pcap_fixtures import header
import test_protocol_parser as s1


# Primary exclusion for flow, ICMP and TCP respectively. A None grants that use.
Reasons = tuple[str | None, str | None, str | None]
TCP = (None, "not_icmp", None)
TCP_CUT = (None, "not_icmp", "truncated_tcp")
UDP = (None, "not_icmp", "not_tcp")
ICMP = ("not_tcp_udp", None, "not_tcp")
NO_FIELDS = ("transport_fields_unavailable",) * 3
FRAGMENT = ("ipv4_fragment",) * 3
UNSUPPORTED = ("unsupported",) * 3
MALFORMED = ("malformed",) * 3
LABELS: dict[str, Reasons] = {
    "tcp-syn": TCP, "tcp-data": TCP, "seq-ack": TCP, "flags-0": TCP,
    "data-padding-cut": TCP, "tcp-fcs-cut": TCP, "tcp-data-cut": TCP_CUT,
    "tcp-cut-19": NO_FIELDS, "tcp-opts-cut-3": NO_FIELDS,
    "udp-min": UDP, "udp-ports": UDP, "udp-data-cut": UDP, "udp-cut-7": NO_FIELDS,
    "echo": ICMP, "icmp-error": ICMP, "icmp-cut-7": NO_FIELDS,
    "icmp-body-cut": ("not_tcp_udp", "truncated_icmp", "not_tcp"),
    "fragment-6-8192": FRAGMENT, "fragment-6-8195": FRAGMENT,
    "fragment-6-6": FRAGMENT, "fragment-cut": FRAGMENT,
    "fragment-17-8192": FRAGMENT, "fragment-1-6": FRAGMENT,
    "F03-max-offset": MALFORMED, "F01-reserved": MALFORMED,
    "offset-large": MALFORMED, "udp-invalid-cut": MALFORMED,
    "short-wire": MALFORMED, "eth-cut-13": ("missing_ethernet",) * 3,
    "ip-cut-19": ("missing_ipv4",) * 3, "ip-unknown": UNSUPPORTED,
    "ethertype-34525": UNSUPPORTED, "udp-ip-extra": UNSUPPORTED,
    "F05-surplus": UNSUPPORTED, "F05-surplus-cut-11": NO_FIELDS,
}


def import_cases(path: Path, cases: list[s1.Case]) -> Capture:
    with path.open("wb") as stream:
        stream.write(header(link=cases[0].link))
        for case in cases:
            assert case.link == cases[0].link
            data = case.wire[:case.capture]
            stream.write(pack("<IIII", 1, 0, len(data), len(case.wire)) + data)
    return load_capture(path, limits=ParserLimits())


@pytest.fixture(scope="module")
def packets(tmp_path_factory: pytest.TempPathFactory) -> dict[str, PacketRecord]:
    base = tmp_path_factory.mktemp("evidence")
    cases = s1.network_cases() + s1.transport_cases() + s1.review_cases()
    selected = [c for c in cases if c.name in LABELS]
    assert {c.name for c in selected} == LABELS.keys()
    result = {}
    for link in sorted({c.link for c in selected}):
        group = [c for c in selected if c.link == link]
        capture = import_cases(base / str(link), group)
        index = build_evidence_index(capture)
        assert len(capture.records) == len(group)
        for i, case in enumerate(group, 1):
            row = index.lookup(i)
            assert row is capture.records[i - 1] and row.parse_status == case.status
            result[case.name] = row
    return result


@pytest.mark.parametrize("name,expected", LABELS.items())
def test_imported_eligibility(packets: dict[str, PacketRecord], name: str, expected: Reasons) -> None:
    row = packets[name]
    before = asdict(row)
    result = classify_packet(row)
    assert (result.flow_exclusion, result.icmp_exclusion, result.tcp_exclusion) == expected
    assert (result.flow_eligible, result.icmp_eligible, result.tcp_candidate) == tuple(
        reason is None for reason in expected)
    assert asdict(row) == before


def test_real_zero_fields(tmp_path: Path) -> None:
    tcp = pack("!HHIIHHHH", 0, 0, 0, 0, 0x5000, 0, 0, 0)
    cases = [s1.Case("zero-tcp", s1.frame(tcp, proto=6), "ok", {}),
             s1.Case("zero-icmp", s1.frame(bytes(8), proto=1), "ok", {})]
    capture = import_cases(tmp_path / "zero", cases)
    first, second = capture.records
    assert (first.src_port, first.dst_port, first.tcp_seq, first.tcp_ack,
            first.tcp_flags, first.tcp_payload_len) == (0,) * 6
    assert classify_packet(first).tcp_candidate and classify_packet(first).flow_eligible
    assert second.icmp_code == second.icmp_type == 0
    assert classify_packet(second).icmp_eligible and second.src_port is second.dst_port is None


def test_null_and_shorter_snapshot(packets: dict[str, PacketRecord]) -> None:
    cut = packets["tcp-data-cut"]
    assert cut.tcp_payload_len is None and cut.tcp_seq is not None
    assert classify_packet(cut).flow_eligible and not classify_packet(cut).tcp_candidate
    assert cut.tcp_payload_len is None
    padded = packets["data-padding-cut"]
    assert padded.captured_len < padded.original_len and classify_packet(padded).tcp_candidate
    for name in ("udp-ip-extra", "F05-surplus-cut-11", "tcp-cut-19"):
        assert packets[name].src_port is packets[name].dst_port is None
    assert packets["F01-reserved"].src_ip is not None


@pytest.fixture
def tcp(packets: dict[str, PacketRecord]) -> PacketRecord:
    return replace(packets["tcp-syn"], packet_id=1)


@pytest.mark.parametrize("key", [
    "src_mac", "dst_mac", "src_ip", "dst_ip", "ethertype", "ip_proto", "ip_id",
    "fragment_offset", "more_fragments", "src_port", "dst_port", "tcp_seq", "tcp_ack", "tcp_flags",
])
def test_defensive_missing_field(tcp: PacketRecord, key: str) -> None:
    # Deliberate manual inconsistencies supplement the real S1 outputs above.
    result = classify_packet(replace(tcp, **{key: None}))
    assert not (result.flow_eligible or result.icmp_eligible or result.tcp_candidate)


@pytest.mark.parametrize("change", [{"more_fragments": True}, {"fragment_offset": 8},
                                     {"parse_status": "malformed"}, {"parse_status": "unsupported"}])
def test_header_alone_not_sufficient(tcp: PacketRecord, change: dict[str, object]) -> None:
    result = classify_packet(replace(tcp, **change))
    assert not (result.flow_eligible or result.icmp_eligible or result.tcp_candidate)


def test_unknown_length_not_zero(tcp: PacketRecord) -> None:
    result = classify_packet(replace(tcp, tcp_payload_len=None))
    assert result.tcp_exclusion == "unknown_tcp_payload_length"
    assert not result.flow_eligible
    assert not result.tcp_candidate


def test_immutable(tcp: PacketRecord) -> None:
    index = build_evidence_index(Capture((tcp,)))
    result = classify_packet(tcp)
    with pytest.raises(FrozenInstanceError):
        index._capture = Capture(())  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.tcp_exclusion = None  # type: ignore[misc]


def test_two_real_captures(tmp_path: Path) -> None:
    cases = {c.name: c for c in s1.transport_cases()}
    first = import_cases(tmp_path / "first", [cases["tcp-syn"]])
    second = import_cases(tmp_path / "second", [cases["echo"]])
    a, b = build_evidence_index(first), build_evidence_index(second)
    assert a.lookup(1) is first.records[0] and a.lookup(1).ip_proto == 6
    assert b.lookup(1) is second.records[0] and b.lookup(1).ip_proto == 1
    assert a.lookup(1) is not b.lookup(1)


def test_order_and_duplicates(tcp: PacketRecord) -> None:
    capture = Capture((tcp, replace(tcp, packet_id=2), replace(tcp, packet_id=3, ts_ns=0)))
    index = build_evidence_index(capture)
    for i, record in enumerate(capture.records, 1):
        assert index.lookup(i) is record
    assert index.lookup(1) is not index.lookup(2)
    assert index.lookup(3).ts_ns < index.lookup(1).ts_ns


def test_empty() -> None:
    index = build_evidence_index(Capture(()))
    with pytest.raises(IndexError):
        index.lookup(1)


@pytest.mark.parametrize("bad", [False, True, 1.0, "1", None, b"1", []])
def test_strict_lookup_type(tcp: PacketRecord, bad: object) -> None:
    with pytest.raises(TypeError):
        build_evidence_index(Capture((tcp,))).lookup(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [0, -1, -2, 2, 1 << 100])
def test_strict_lookup_bounds(tcp: PacketRecord, bad: int) -> None:
    with pytest.raises(IndexError):
        build_evidence_index(Capture((tcp,))).lookup(bad)


@pytest.mark.parametrize("bad", [None, (), Capture([]), Capture((None,)), Capture(({},))])
def test_bad_capture(bad: object) -> None:
    with pytest.raises(TypeError):
        build_evidence_index(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [True, False, 1.0, "1", None])
def test_invalid_stored_id(tcp: PacketRecord, bad: object) -> None:
    with pytest.raises(TypeError):
        build_evidence_index(Capture((replace(tcp, packet_id=bad),)))


@pytest.mark.parametrize("ids", [(0,), (-1,), (2,), (1, 1), (1, 3), (2, 1)])
def test_not_contiguous(tcp: PacketRecord, ids: tuple[int, ...]) -> None:
    capture = Capture(tuple(replace(tcp, packet_id=i) for i in ids))
    with pytest.raises(ValueError):
        build_evidence_index(capture)
    with pytest.raises(ValueError):
        EvidenceIndex(capture)


@pytest.mark.parametrize("bad", [True, 2, None])
def test_version(tcp: PacketRecord, bad: object) -> None:
    row = replace(tcp, schema_version=bad)
    with pytest.raises(ValueError):
        build_evidence_index(Capture((row,)))
    with pytest.raises(ValueError):
        classify_packet(row)


def test_large_index(tcp: PacketRecord) -> None:
    capture = Capture(tuple(replace(tcp, packet_id=i) for i in range(1, 100_001)))
    index = build_evidence_index(capture)
    for i in (1, 50_000, 100_000, 42):
        assert index.lookup(i) is capture.records[i - 1]
