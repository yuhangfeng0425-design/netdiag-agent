"""Capture-local access and analysis eligibility for S2.1 validated records."""

from dataclasses import dataclass, field
from enum import StrEnum

from .models import Capture, PacketRecord


class Exclusion(StrEnum):
    MALFORMED = "malformed"
    FRAGMENT = "ipv4_fragment"
    UNSUPPORTED = "unsupported"
    ETHERNET = "missing_ethernet"
    IPV4 = "missing_ipv4"
    TRANSPORT = "transport_fields_unavailable"
    NOT_PORT_PROTOCOL = "not_tcp_udp"
    NOT_ICMP = "not_icmp"
    NOT_TCP = "not_tcp"
    TRUNCATED_ICMP = "truncated_icmp"
    TRUNCATED_TCP = "truncated_tcp"
    UNKNOWN_PAYLOAD = "unknown_tcp_payload_length"


@dataclass(frozen=True, slots=True)
class PacketEligibility:
    """One primary exclusion per use. None grants that use only."""

    flow_exclusion: Exclusion | None
    icmp_exclusion: Exclusion | None
    tcp_exclusion: Exclusion | None

    @property
    def flow_eligible(self) -> bool:
        return self.flow_exclusion is None

    @property
    def icmp_eligible(self) -> bool:
        return self.icmp_exclusion is None

    @property
    def tcp_candidate(self) -> bool:
        return self.tcp_exclusion is None


def _exclude_all(reason: Exclusion) -> PacketEligibility:
    return PacketEligibility(reason, reason, reason)


def _check_record(packet: PacketRecord) -> None:
    if type(packet) is not PacketRecord:
        raise TypeError("expected PacketRecord")
    if type(packet.schema_version) is not int or packet.schema_version != 1:
        raise ValueError("expected v1 record")


def classify_packet(packet: PacketRecord) -> PacketEligibility:
    """Classify a validated record. A TCP candidate alone proves no event."""
    _check_record(packet)
    if packet.parse_status == "malformed":
        return _exclude_all(Exclusion.MALFORMED)
    if packet.more_fragments is True or packet.fragment_offset not in (None, 0):
        return _exclude_all(Exclusion.FRAGMENT)
    if packet.parse_status not in ("ok", "truncated"):
        return _exclude_all(Exclusion.UNSUPPORTED)
    if packet.src_mac is None or packet.dst_mac is None:
        return _exclude_all(Exclusion.ETHERNET)
    if (packet.ethertype != 0x0800 or packet.src_ip is None or packet.dst_ip is None
            or packet.ip_id is None or packet.ip_proto is None
            or packet.more_fragments is not False or packet.fragment_offset != 0):
        return _exclude_all(Exclusion.IPV4)

    if packet.ip_proto == 1:
        if packet.icmp_type is None or packet.icmp_code is None:
            return _exclude_all(Exclusion.TRANSPORT)
        reason = Exclusion.TRUNCATED_ICMP if packet.parse_status == "truncated" else None
        return PacketEligibility(Exclusion.NOT_PORT_PROTOCOL, reason, Exclusion.NOT_TCP)

    if packet.ip_proto not in (6, 17):
        return _exclude_all(Exclusion.UNSUPPORTED)
    if packet.src_port is None or packet.dst_port is None:
        return _exclude_all(Exclusion.TRANSPORT)
    if packet.ip_proto == 17:
        return PacketEligibility(None, Exclusion.NOT_ICMP, Exclusion.NOT_TCP)

    if packet.tcp_seq is None or packet.tcp_ack is None or packet.tcp_flags is None:
        return _exclude_all(Exclusion.TRANSPORT)
    if packet.parse_status == "truncated":
        return PacketEligibility(None, Exclusion.NOT_ICMP, Exclusion.TRUNCATED_TCP)
    if packet.tcp_payload_len is None:
        return _exclude_all(Exclusion.UNKNOWN_PAYLOAD)
    return PacketEligibility(None, Exclusion.NOT_ICMP, None)


@dataclass(frozen=True, slots=True, eq=False)
class EvidenceIndex:
    """One validated capture per index. Check structure once, never copy rows."""

    _capture: Capture = field(repr=False)

    def __post_init__(self) -> None:
        if type(self._capture) is not Capture or type(self._capture.records) is not tuple:
            raise TypeError("expected Capture with a tuple of records")
        for expected, record in enumerate(self._capture.records, 1):
            _check_record(record)
            if type(record.packet_id) is not int:
                raise TypeError("packet_id must be an integer")
            if record.packet_id != expected:
                raise ValueError("packet_id must be consecutive starting at 1")

    def lookup(self, packet_id: int) -> PacketRecord:
        """Resolve a local ID. Reject implicit conversions and Python negative indexing."""
        if type(packet_id) is not int:
            raise TypeError("packet_id must be an integer")
        records = self._capture.records
        if not 1 <= packet_id <= len(records):
            raise IndexError("packet_id outside this capture")
        return records[packet_id - 1]


def build_evidence_index(capture: Capture) -> EvidenceIndex:
    return EvidenceIndex(capture)
