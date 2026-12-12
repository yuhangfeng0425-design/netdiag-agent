# NetDiag Agent

**AI-Powered Network Diagnostics for SD-WAN**

Status: **In development · classic PCAP record reader verified** · Target release: V1.0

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
The C11 reader validates classic PCAP 2.4 Ethernet headers and reads one record at a time. It supports both byte orders and converts microsecond or nanosecond timestamps to integer nanoseconds. Protocol parsing, the product CLI and NDJSON output are pending.

Run both test suites from the repository root on Linux with GCC, GNU Make, glibc and pytest in `.venv`. The record tests use glibc streams and GNU linker wrapping to simulate I/O and allocation failures.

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
