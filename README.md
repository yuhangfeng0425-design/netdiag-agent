# NetDiag Agent

**AI-Powered Network Diagnostics for SD-WAN**

Status: **In development · classic PCAP CLI verified (S1.3, R01 and T01)** · Target release: V1.0

An independent engineering prototype combining a C/Linux packet parser, network diagnostics and an evidence-driven AI agent for enterprise WAN troubleshooting. It is not a production SD-WAN controller and is not affiliated with a network vendor.

## Planned capabilities
- Native C parsing of classic PCAP, Ethernet II, IPv4, TCP, UDP and ICMP.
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
The project is planned as AI-assisted engineering with human review, manual verification and reproducible testing. Actual implementation status and measured results will be documented as development proceeds.

## Setup and results
The C11 parser reads classic PCAP 2.4 Ethernet files one record at a time. It supports both byte orders and converts microsecond or nanosecond timestamps to integer nanoseconds.

Build on Linux with GCC and GNU Make. The example uses the project's Python environment to generate a synthetic input.

```bash
make
.venv/bin/python scripts/generate_pcap_fixtures.py --records --output-dir build/record-fixtures
build/packet_parser --input build/record-fixtures/multiple.pcap
```

The CLI accepts one local regular file. Captured bytes are limited to 1 MiB per record. The separate 50 MiB upload limit does not apply to local files.

Standard output contains one [schema version 1](docs/ARCHITECTURE.md#4-c-解析接口) JSON object per record, with consecutive `packet_id` values starting at 1. A valid header with no records produces no lines. The CLI emits no payload. Protocol decoding is pending, so every record currently has `parse_status="unsupported"` and all protocol fields are `null`. A shorter capture remains visible through `captured_len < original_len`.

Diagnostics go to standard error. Exit code 0 means the entire file was processed, 2 indicates an argument, input or format error, and 3 indicates a runtime failure. **Discard all output on any nonzero exit.** A late error may leave partial NDJSON on stdout. Downstream consumers must verify the process exit status before using any records for diagnosis.

### Tests

Run the header, record and CLI suites with pytest in `.venv`. Test-only binaries use glibc streams and GNU linker wrapping to simulate I/O and allocation failures.

```bash
make test
make test-sanitize
```

Tests generate synthetic files in temporary directories. To inspect them, run `.venv/bin/python scripts/generate_pcap_fixtures.py` for global headers or add `--records --output-dir build/record-fixtures` for records. The test drivers report reader outcomes separately from their own exit status.

### Reader contract

Open a binary stream and call `pcap_read_global_header` once. Pass the validated header and a zero-initialized `pcap_record_t` to `pcap_read_record`. Each successful call transfers the captured bytes to the caller. Call `pcap_record_free` after processing each record, before reuse or early exit. Zero captured bytes require no allocation.

Captured length must fit the file's SnapLen, original length and 1 MiB limit. A shorter capture is valid when all declared captured bytes are present. Only `PCAP_EOF` at a record boundary ends the loop normally. Stop on errors and discard partial results for diagnosis.

## Scope and limitations
Offline classic PCAP analysis and explicitly authorized local network experiments only. Packet observations may be incomplete; suspected retransmissions are not direct proof of link packet loss. Recommendations do not automatically change network configuration. Raw traffic and credentials must not be sent to external models or published.

## Future work (out of V1.0 scope)
VXLAN parsing, real-time capture, MCP server integration and local model deployment.
