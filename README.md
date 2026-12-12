# NetDiag Agent

**AI-Powered Network Diagnostics for SD-WAN**

Status: **In development · classic PCAP global header reader under review** · Target release: V1.0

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
The C11 reader validates the 24-byte global header of classic PCAP 2.4 Ethernet files. It recognizes both byte orders and microsecond or nanosecond precision. Record and protocol parsing, the product CLI and NDJSON output are pending.

On Linux with GCC, Make and pytest available in the project's Python virtual environment, run the header tests from the repository root.

```bash
make test-header
make test-header-sanitize
```

The tests generate synthetic files in a temporary directory. To inspect the same inputs locally, run `.venv/bin/python scripts/generate_pcap_fixtures.py`. This writes to `fixtures/synthetic/pcap_header/`. The test driver reports reader results, including expected input errors, separately from its own exit status.

## Scope and limitations
Offline classic PCAP analysis and explicitly authorized local network experiments only. Packet observations may be incomplete; suspected retransmissions are not direct proof of link packet loss. Recommendations do not automatically change network configuration. Raw traffic and credentials must not be sent to external models or published.

## Future work (out of V1.0 scope)
VXLAN parsing, real-time capture, MCP server integration and local model deployment.
