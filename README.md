# NetDiag Agent

**AI-Powered Network Diagnostics for SD-WAN**

**S1–S6 technical acceptance passed** · S2.1–S2.7, R03 and T04 passed independent review and owner acceptance. The independent review covered 522 Analyzer tests in three groups and 350 ordinary S1 tests. See the [test plan](docs/TEST_PLAN.md) for the interrupted first run, timings and scope. S3.1–S3.5, S3, R08 and T05 passed independent review and owner acceptance for controlled localhost and failure tests. S4.1–S4.6, S4, R09, R10, T06 and T07 passed independent review within the documented scope. S5 covers R04, R05, R12, T08 and T09. S6 covers R06 and T10. S7 and S8 are pending.

An independent engineering prototype combining a C/Linux packet parser, network diagnostics and an evidence-driven AI agent for enterprise WAN troubleshooting. It is not a production SD-WAN controller and is not affiliated with a network vendor.

## Delivered in S1
The C11 parser reads classic PCAP files and decodes Ethernet II, IPv4, TCP, UDP and ICMP headers. S1.1–S1.6, R01–R02 and T01–T03 passed within the [documented test scope](docs/TEST_PLAN.md).

## S4 integration
The isolated Linux lab uses three fixed UDP endpoint pairs and server-side netem to measure normal, delayed, variable-delay and loss conditions. A verified live session can evaluate one complete window at a time and return preferred and backup candidates. Evaluation never changes routes. Archived results cannot authorize a fresh decision. See the [interface](docs/ARCHITECTURE.md#65-主动测量与链路质量评估), [lab results](reports/S4_t06.json) and [quality results](reports/S4_t07.json).

## S5 evidence-based diagnostics
The agent uses native Function Calling with DeepSeek `deepseek-flash`. It projects supported questions into a local intent and bounded conditions. The model receives that projection and sanitized tool results. It can choose from the six read-only tools `get_flow_stats`, `analyze_tcp`, `analyze_rtt`, `inspect_packets`, `compare_links` and `analyze_connections`.

The model selects facts by metric and evidence ID. The host verifies the target and evidence, reads values locally and renders a six-field report with limitations and confidence. The vocabulary is finite. Link comparisons require a current, trusted lab session. Live model use requires explicit approval. Offline packet analysis remains available without model access.

The [test plan](docs/TEST_PLAN.md) separates offline checks of all six tools from a live smoke test of one synthetic packet-count question.

## S6 local dashboard

From the project root on WSL2/Linux, use the project virtual environment and open http://127.0.0.1:8512 after startup.

```bash
make build/packet_parser
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -B -m streamlit run app/main.py --server.address=127.0.0.1 --server.port=8512 --server.headless=true --browser.gatherUsageStats=false
```

Upload an authorized classic PCAP (up to 50 MiB) and start analysis. Packet analysis and archived link results work offline. The UI cannot start probes. For a paid diagnosis, supply `DEEPSEEK_API_KEY` through the server environment and approve one diagnosis in the UI. One diagnosis may make several requests. The guardian checks Linux subreaper support, parent-death signaling and access to the procfs children list before starting the worker. Stop the server with Ctrl+C.

## Planned capabilities
- Reproducible tests and baseline-versus-agent evaluation.

## Documentation
- [Requirements](docs/REQUIREMENTS.md)
- [Development plan](docs/DEVELOPMENT_PLAN.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Test plan](docs/TEST_PLAN.md)

## Development methodology
The project uses AI-assisted engineering, human review and reproducible testing. The [test plan](docs/TEST_PLAN.md) records the results and limitations of each completed stage.

## Setup and results
The C11 parser reads classic PCAP 2.4 Ethernet files one record at a time. It supports both byte orders and converts microsecond or nanosecond timestamps to integer nanoseconds.

Build on Linux with GCC and GNU Make. The example uses the project's Python environment to generate a synthetic input.

```bash
make
.venv/bin/python scripts/generate_pcap_fixtures.py --records --output-dir build/record-fixtures
build/packet_parser --input build/record-fixtures/multiple.pcap
```

This example exercises record boundaries. Expect three JSON lines with packet statuses `malformed`, `malformed` and `unsupported`, and exit code 0 for a structurally valid PCAP.

The CLI accepts one local regular file. Captured bytes are limited to 1 MiB per record. The separate 50 MiB upload limit does not apply to local files.

Standard output contains one [schema version 1](docs/ARCHITECTURE.md#4-c-解析接口) JSON object per record, with consecutive `packet_id` values starting at 1. A valid header with no records produces no lines. The CLI emits no payload. Ethernet II, IPv4 and supported transport headers are decoded within the captured and declared lengths. Unavailable fields are `null`. A shorter capture remains visible through `captured_len < original_len`.

Packet status applies to each record independently.

- `ok` indicates a complete supported IP packet with a validated TCP, UDP or ICMP header. Checksums and option contents are outside this check.
- `unsupported` includes structurally valid IPv4 fragments, UDP surplus areas, other protocols and unhandled Ethernet formats. No transport metadata is inferred from fragments.
- `truncated` indicates missing captured bytes needed by a recognized layer. Missing padding or FCS alone does not truncate a complete IP packet.
- `malformed` indicates a structural contradiction, such as an IP length exceeding the available original frame.

For the fragment, flag and length conventions see [protocol field semantics](docs/ARCHITECTURE.md#41-报文边界与字段口径).

Diagnostics go to standard error. Exit code 0 means the entire file was processed, 2 indicates an argument, input or format error, and 3 indicates a runtime failure. **Discard all output on any nonzero exit.** A late error may leave partial NDJSON on stdout. Downstream consumers must verify the process exit status before using any records for diagnosis.

### Python import (S2.1, accepted)

On Linux/WSL with Python 3.11+ and procfs, build the normal parser with `make` and generate the synthetic example above. From the repository root run the following in Python.

```python
from pathlib import Path
from analyzer import ParserLimits, load_capture

capture = load_capture(Path("build/record-fixtures/multiple.pcap"), limits=ParserLimits())
print(len(capture.records))  # 3
```

The importer returns an immutable batch only after successful process exit, both pipe EOFs, strict v1 validation and file consistency checks. A header-only capture returns an empty tuple. Handle `ParserError` (reason and optional returncode) and `SchemaError` as whole-import failures. Invalid budgets raise `ValueError`. The defaults cap imports at 100,000 records, 64 MiB of stdout and 30 seconds. See the [resource and integrity limits](docs/ARCHITECTURE.md#43-python-导入边界s21) for details. The trusted parser and Python installation must be protected against modification.

Local and independent runs each passed 260 importer tests and 261 CLI regression tests. See the [test plan](docs/TEST_PLAN.md) for the separate synthetic compatibility check. To run the importer tests with the existing pytest environment, use these commands.

```bash
make build/packet_parser build/test_cli_faults
.venv/bin/python -m pytest -q tests/test_analyzer_schema.py tests/test_analyzer_importer.py
```

### Local packet evidence (S2.2, accepted)

Use the capture from the previous example. Each index holds a reference to one capture. A packet ID has meaning only within that capture.

```python
from analyzer import build_evidence_index, classify_packet

index = build_evidence_index(capture)
packet = index.lookup(1)
eligibility = classify_packet(packet)
print(eligibility.flow_eligible, eligibility.flow_exclusion)  # False malformed
```

Every imported record remains available, including fragments and malformed records. Eligibility describes which records later analysis may use. A TCP candidate alone establishes no event or RTT. Run `.venv/bin/python -m pytest -q tests/test_analyzer_evidence.py` after building the parser.

### Bidirectional flows (S2.3, accepted)

`build_flows(capture)` from `analyzer` groups TCP and UDP by protocol and numeric IPv4/port endpoint pairs. The result keeps direction and packet IDs in file order. ICMP has separate address-only groups. Throughput uses captured frame bits over the observed time span. A zero span yields `None`. See the [architecture](docs/ARCHITECTURE.md) for exclusions and evidence scope.

Run `.venv/bin/python -m pytest -q tests/test_analyzer_flows.py` after building the parser.

### TCP connection observations (S2.4, accepted)

```python
from analyzer import build_flows, split_connections

flows = build_flows(capture)
observations = split_connections(flows)
```

Use the bound flow table from a single import. TCP events follow file order. Events with no connection key retain a packet ID and a reason. A missing handshake can reflect the start of a capture. A reset flag alone cannot establish how the peer handled it. Only two independently acknowledged FINs produce a complete close observation.

Run `.venv/bin/python -m pytest -q tests/test_analyzer_connections.py` after building the parser. The flow and connection tests include synthetic workloads of 100,000 records each.

### TCP sequence and ACK observations (S2.5, accepted)

`analyze_tcp(observations)` consumes the connection table above. Each analysis separates sequence-consuming events from reverse ACK observations. The original records remain available through `result.connections.flows.index.lookup(packet_id)` on the returned result. Counter categories can overlap. A forward gap alone gives no loss measurement. Candidate repeats, retransmissions and duplicate ACKs remain ambiguous without payload, window and option data.

Run `.venv/bin/python -m pytest -q tests/test_analyzer_sequence.py tests/test_analyzer_tcp.py` for the dedicated tests.

### Passive RTT samples (S2.6, accepted)

```python
from analyzer import analyze_tcp, estimate_rtt

tcp = analyze_tcp(observations)
rtt = estimate_rtt(tcp)
```

Each sample links one data segment to a later reverse pure ACK that advances over exactly that interval. The estimator excludes overlapping sends before confirmation, uncertain ownership, control segments and nonpositive time deltas. Capture location, clock quality and delayed ACKs affect the observed interval. Connection summaries use integer nanoseconds and an exact fractional mean. With no samples, count is zero and all three metrics are `None`. See `rtt.exclusion_counts` for decision counts.

Run `.venv/bin/python -m pytest -q tests/test_analyzer_rtt.py` after building the parser.

### Analyze one capture (S2.7, accepted)

After generating the synthetic file in Setup, run this from the project root.

```bash
.venv/bin/python - <<'PYTHON'
from pathlib import Path
from analyzer import ParserLimits, analyze_capture, load_capture

capture = load_capture(Path("build/record-fixtures/multiple.pcap"), limits=ParserLimits())
result = analyze_capture(capture)
print(result.summary.records, result.summary.excluded)  # 3 3
print(result.index.lookup(1).parse_status)  # malformed
print(len(result.flows.flows), len(result.rtt.samples))  # 0 0
PYTHON
```

The record-boundary example has no eligible transport flow. For a labelled mix of traffic, run the [T04 replay](reports/S2_t04.json) below. The same capture backs `result.flows`, `result.connections`, `result.tcp` and `result.rtt`. Keep IDs local to that result. Exact means use `Fraction`, which needs an explicit representation before JSON encoding.

```bash
make build/packet_parser build/test_cli_faults
.venv/bin/python -m pytest -q tests/test_analyzer_*.py
.venv/bin/python -B scripts/check_t04.py
```

The local integration run passed 522 Analyzer tests and the ordinary S1 suite passed 350 tests. See the [test plan](docs/TEST_PLAN.md) for scopes and independent review status.

### Loopback UDP echo server (S3.1–S3.2, PASS)

Only run the server in an explicitly authorized local experiment. On Linux, build it with `make build/probe_server`. Start it with `build/probe_server --bind 127.0.0.1 --port 0`. Both options are required. Port 0 requests an exclusively bound ephemeral port. An explicit port must be in 1024–65535. Read `READY <port>` from stderr before using that endpoint. Stdout stays empty. Use SIGINT or SIGTERM to stop it early.

The server accepts only [24-byte NDGP v1 requests](docs/ARCHITECTURE.md#6-socket-与链路接口) from 127.0.0.1 with a nonprivileged source port and sequence 1–100. It echoes the sequence and nonce with a reply marker. The nonce provides correlation only. Per process, the limits are 45 seconds, 4096 datagrams, 8192 wait iterations and 100 replies with at least 50 ms between sends. Invalid and rate-limited requests are dropped. Exit 0 indicates normal stop or expiry, 2 invalid arguments and 3 a runtime or budget failure.

The first two targets below are offline. The last two explicitly start supervised loopback tests on owned endpoints. The ordinary parser targets remain offline.

```bash
make -B test-probe-wire
make -B test-probe-wire-sanitize
make -B test-probe-server
make -B test-probe-server-sanitize
```

### Loopback UDP probe client and metrics (S3.3–S3.4, PASS)

Build both binaries with `make build/probe_server build/probe_client`. Only use an explicitly authorized, isolated loopback experiment. Start your own server as described above and use its current READY port while it remains bound. Replace PORT in the following command with that number. Never target an unknown service.

```text
build/probe_client --host 127.0.0.1 --port PORT --count 5 --timeout-ms 500
```

The client accepts one explicit port (1024–65535), count N (1–100) and timeout T (1–1000 ms), with (N−1) × max(T,100) + T ≤ 25000 ms. It sends once per sequence with a fresh nonce, waits for a matching reply and spaces attempts by at least 100 ms. The 30-second monotonic budget includes output. Drain stdout promptly and supervise the process with an external timeout. Scheduling and blocking I/O can delay exit.

A successful run writes N probe rows followed by one summary in [active NDJSON v1](docs/ARCHITECTURE.md#6-socket-与链路接口). Exit 0 permits timeouts and individual send errors. Discard the entire batch on argument errors (2), runtime errors (3), abnormal exit, incomplete output or inconsistent counts. Active RTT uses local monotonic time, separately from passive TCP observations. Loss is the fraction of successful sends without a timely valid reply. Percentiles use nearest rank. Jitter averages absolute differences between consecutive valid RTTs in sequence order. Missing metrics are null.

Statistics tests are offline. Client tests start owned loopback endpoints and include a C client/server smoke test.

```bash
make -B test-probe-stats
make -B test-probe-stats-sanitize
make -B test-probe-client
make -B test-probe-client-sanitize
```

### Integrated probe verification (S3.5, PASS)

The [T05 report](reports/S3_t05.json) records the two local builds, measured batches, test-side calculations and a separate independent acceptance summary. Independent review passed all 13 requirements and 700 distinct tests, including the ordinary parser regression. From the repository root, use an existing Python 3.11+ environment with pytest. The first command checks the saved observations offline. The Make commands start supervised IPv4 UDP experiments exclusively on owned localhost endpoints and require explicit authorization.

```bash
PYTHON="$PWD/.venv/bin/python"
"$PYTHON" -B scripts/check_t05.py
make -B test-probe PYTHON="$PYTHON"
make -B test-probe-sanitize PYTHON="$PYTHON"
```

To run just the eight integration tests, use `test-probe-integration` and `test-probe-integration-sanitize` or run `"$PYTHON" -B scripts/check_t05.py --replay`. The latter checks the saved report first. For the separate 45-second idle expiry check, build the ordinary server and run `"$PYTHON" -B scripts/check_t05.py --expiry`. These commands leave the recorded observations intact. Dynamic timings vary. Compare each batch with its own recomputed summary.

Both probe suites passed 350 local tests each. The separate offline parser suite passed 350, giving 700 distinct tests. See the [T05 traceability table](docs/TEST_PLAN.md) for observed values, fault injection, stop conditions and limitations. Missing round trips cannot identify one-way loss. Process limits apply individually. Namespace and traffic shaping experiments remain outside this run.

### Tests

Run the header, record, CLI and protocol suites with pytest in `.venv`. Test-only binaries use glibc streams and GNU linker wrapping to simulate I/O and allocation failures.

```bash
make test
make test-sanitize
```

Tests generate synthetic files in temporary directories. To inspect them, run `.venv/bin/python scripts/generate_pcap_fixtures.py` for global headers or add `--records --output-dir build/record-fixtures` for records. The reader test drivers report outcomes separately from their own exit status. Protocol tests build synthetic packets and compare all 23 output fields against known answers in `tests/test_protocol_parser.py`.

### Reader contract

Open a binary stream and call `pcap_read_global_header` once. Pass the validated header and a zero-initialized `pcap_record_t` to `pcap_read_record`. Each successful call transfers the captured bytes to the caller. Call `pcap_record_free` after processing each record, before reuse or early exit. Zero captured bytes require no allocation.

Captured length must fit the file's SnapLen, original length and 1 MiB limit. A shorter capture is valid when all declared captured bytes are present. Only `PCAP_EOF` at a record boundary ends the loop normally. Stop on errors and discard partial results for diagnosis.

For a separate offline comparison, run `make compare-tshark` with tshark on PATH. The script generates temporary packets with synthetic addresses, reads them with `tshark -n -r` and compares raw transport fields with CLI output. It never captures live traffic. To reproduce the [recorded JSON](reports/S1_tshark.json) after building, run `.venv/bin/python scripts/compare_tshark.py > build/tshark.json`.

S1.6 verification on Linux passed 350 pytest cases in each of the ordinary and ASan/UBSan builds with leak detection enabled for the latter. The WSL comparison with tshark 4.2.2 matched 1,376 of 1,376 comparable values across 88 synthetic records. See the [test plan](docs/TEST_PLAN.md) for exclusions and scope.

## Scope and limitations
Classic PCAP parsing runs locally. Network experiments and live model requests require explicit authorization. Packet observations may be incomplete; suspected retransmissions are not direct proof of link packet loss. Recommendations do not automatically change network configuration. Raw traffic and credentials must not be sent to external models or published.

## Future work (out of V1.0 scope)
VXLAN parsing, real-time capture, MCP server integration and local model deployment.
