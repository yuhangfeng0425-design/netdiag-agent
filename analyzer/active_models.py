"""Active UDP measurements. No PCAP identifiers or passive TCP estimates."""
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Sampling:
    client_sha256: str
    server_sha256: str
    count: int = 5
    timeout_ms: int = 200
    protocol: str = "NDGP-v1/active-v2"
    clock: str = "CLOCK_MONOTONIC"
    direction: str = "client-server-client"
    client_gap_ms: int = 100
    server_gap_ms: int = 50
    window: str = "single-L1-12s-stop-2s"


@dataclass(frozen=True, slots=True)
class ProcessReceipt:
    role: str
    address: str
    port: int
    interface: str
    ifindex: int
    namespace: tuple[int, int]
    pid: int
    start_ticks: int
    grant_sha256: str
    gate_device: int
    gate_inode: int
    stdout_pipe: int
    stderr_pipe: int
    issued_ns: int
    finished_ns: int
    returncode: int
    stdout_bytes: int
    stderr_bytes: int
    stdout_eof: bool
    stderr_eof: bool


@dataclass(frozen=True, slots=True)
class ProbeRow:
    seq: int
    status: str
    rtt_ns: int | None


@dataclass(frozen=True, slots=True)
class ProbeSummary:
    sent: int
    send_errors: int
    samples: int
    timeouts: int
    loss_millionths: int | None
    p50_ns: int | None
    p95_ns: int | None
    jitter_pairs: int
    jitter_ns: int | None


@dataclass(frozen=True, slots=True)
class Measurement:
    run_id: str
    window_id: str
    link_id: str
    batch_id: str
    sampling: Sampling
    sampling_sha256: str
    plan_sha256: str
    controller_sha256: str
    controller_pid: int
    supervisor_pid: int
    ledger_sha256: str
    queue: str
    client: ProcessReceipt
    server: ProcessReceipt
    rows: tuple[ProbeRow, ...]
    summary: ProbeSummary
    raw_sha256: str


@dataclass(frozen=True, slots=True)
class MeasurementWindow:
    window_id: str
    # Ordered L1, L2, L3. Unscheduled slots cannot supply measurements.
    slots: tuple[Measurement | None, Measurement | None, Measurement | None]


@dataclass(frozen=True, slots=True)
class MeasurementRound:
    number: int
    windows: tuple[MeasurementWindow, MeasurementWindow, MeasurementWindow]
    # Complete canonical events including bindings, queue snapshots and timing.
    journal: bytes
    journal_sha256: str
