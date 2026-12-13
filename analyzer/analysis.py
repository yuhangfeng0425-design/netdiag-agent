"""One immutable view of a single validated capture."""

from dataclasses import dataclass

from .connections import TcpConnectionTable, split_connections
from .evidence import EvidenceIndex
from .flows import CaptureSummary, FlowTable, build_flows
from .models import Capture, ParserLimits
from .rtt import RttAnalysis, estimate_rtt
from .sequence import MAX_SEGMENTS
from .tcp import TcpAnalysisTable, analyze_tcp


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Only the terminal result owns the chain. No independently supplied tables."""

    rtt: RttAnalysis

    @property
    def tcp(self) -> TcpAnalysisTable:
        return self.rtt.tcp_analysis

    @property
    def connections(self) -> TcpConnectionTable:
        return self.tcp.connections

    @property
    def flows(self) -> FlowTable:
        return self.connections.flows

    @property
    def summary(self) -> CaptureSummary:
        return self.flows.summary

    @property
    def index(self) -> EvidenceIndex:
        return self.flows.index


def analyze_capture(capture: Capture, *, segment_limit: int = MAX_SEGMENTS) -> AnalysisResult:
    """Analyze an entire load_capture result. Limits may only be tightened."""
    if type(capture) is not Capture or type(capture.records) is not tuple:
        raise TypeError("expected a validated Capture")
    if len(capture.records) > ParserLimits().max_records:
        raise ValueError("capture exceeds the import record budget")
    flows = build_flows(capture)
    connections = split_connections(flows)
    tcp = analyze_tcp(connections, segment_limit=segment_limit)
    return AnalysisResult(estimate_rtt(tcp))
