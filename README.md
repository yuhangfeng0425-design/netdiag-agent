# NetDiag Agent

**AI-Powered Network Diagnostics for SD-WAN**

**S1 PASS · Classic PCAP parser accepted** · V1.0 remains in development. S2.1 import passed independent review. S2.2 evidence lookup and eligibility passed independent review. Flow and TCP analysis and stages S3–S8 remain pending.

An independent engineering prototype combining a C/Linux packet parser, network diagnostics and an evidence-driven AI agent for enterprise WAN troubleshooting. It is not a production SD-WAN controller and is not affiliated with a network vendor.

## Delivered in S1
The C11 parser reads classic PCAP files and decodes Ethernet II, IPv4, TCP, UDP and ICMP headers. S1.1–S1.6, R01–R02 and T01–T03 passed within the [documented test scope](docs/TEST_PLAN.md).

## Planned capabilities
- Flow statistics, TCP anomaly indicators and RTT estimation.
- Controlled Linux socket probing, network fault simulation and multi-link quality assessment.
- Read-only LLM tool calling, traceable evidence, privacy-aware diagnostics and Streamlit UI.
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

Local and independent runs each passed 260 importer tests and 261 CLI regression tests. See the [test plan](docs/TEST_PLAN.md) for the separate synthetic compatibility check. Flow statistics, TCP inference and RTT analysis are pending. To run the importer tests with the existing pytest environment, use these commands.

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
Offline classic PCAP analysis and explicitly authorized local network experiments only. Packet observations may be incomplete; suspected retransmissions are not direct proof of link packet loss. Recommendations do not automatically change network configuration. Raw traffic and credentials must not be sent to external models or published.

## Future work (out of V1.0 scope)
VXLAN parsing, real-time capture, MCP server integration and local model deployment.
