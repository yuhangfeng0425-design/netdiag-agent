# NetDiag Agent

**AI-Powered Network Diagnostics for SD-WAN**

Status: **Planning / not implemented yet** · Target release: V1.0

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
Implementation has not started. Build/run commands, dependencies, screenshots and measured test results will be added after verification. No performance or diagnostic accuracy claims are made yet.

## Scope and limitations
Offline classic PCAP analysis and explicitly authorized local network experiments only. Packet observations may be incomplete; suspected retransmissions are not direct proof of link packet loss. Recommendations do not automatically change network configuration. Raw traffic and credentials must not be sent to external models or published.

## Future work (out of V1.0 scope)
VXLAN parsing, real-time capture, MCP server integration and local model deployment.
