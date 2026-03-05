# SecureMesh — AI Multi-Agent Security Orchestrator

An AI-powered security platform that orchestrates specialized agents using MCP (Model Context Protocol) and A2A (Agent-to-Agent) protocols for automated threat intelligence, vulnerability scanning, compliance assessment, and risk analysis.

## Overview

SecureMesh coordinates multiple AI-driven security agents through a unified orchestrator, enabling:

- **Automated Threat Intelligence** — aggregates and correlates threat data from multiple sources
- **Vulnerability Scanning** — identifies security weaknesses with CVE mapping and severity scoring
- **Compliance Assessment** — evaluates posture against NIST CSF, ISO 27001, CIS Controls, and more
- **Risk Analysis** — classifies and prioritizes risks with business impact scoring
- **Real-Time Activity Feed** — live monitoring of all agent operations
- **Executive Reporting** — generates HTML and JSON reports for stakeholders

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  SecureMesh CLI                       │
│               (securemesh.py)                         │
└──────────────────────┬──────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────┐
│               Orchestrator                           │
│            (orchestrator.py)                          │
│                                                      │
│  ┌─────────┐  ┌─────────┐  ┌──────────┐  ┌────────┐│
│  │ Threat  │  │  Vuln   │  │Compliance│  │  Risk  ││
│  │  Intel  │  │ Scanner │  │ Assessor │  │Analyst ││
│  │  Agent  │  │  Agent  │  │  Agent   │  │ Agent  ││
│  └────┬────┘  └────┬────┘  └────┬─────┘  └───┬────┘│
└───────┼────────────┼────────────┼─────────────┼─────┘
        │            │            │             │
┌───────▼────────────▼────────────▼─────────────▼─────┐
│              MCP & A2A Protocol Layer                 │
│  (mcp_protocol.py, a2a_protocol.py)                  │
└─────────────────────────────────────────────────────┘
```

## Features

### Specialized Security Agents
- **Threat Intelligence Agent** — collects IOCs, threat feeds, and attack pattern data
- **Vulnerability Scanner Agent** — scans targets against CVE databases with CVSS scoring
- **Compliance Assessment Agent** — maps controls to NIST CSF 2.0, ISO 27001, CIS Controls v8
- **Risk Analyst Agent** — evaluates business risk with likelihood/impact matrices

### Protocol Support
- **MCP (Model Context Protocol)** — structured tool invocation for each agent capability
- **A2A (Agent-to-Agent)** — inter-agent communication for correlated analysis

### Reporting
- Executive HTML reports with risk dashboards
- JSON export for SIEM/GRC integration
- Real-time activity feed during operations

## Installation

```bash
git clone https://github.com/atkens4real2000-sudo/SecureMesh-AI-Security-Orchestrator.git
cd SecureMesh-AI-Security-Orchestrator

pip install -r requirements.txt
```

**Requirements:**
- Python 3.8+

## Usage

### Interactive CLI

```bash
python3 securemesh.py
```

This launches the interactive console with options to:
1. Run full security assessment
2. Execute individual agents
3. View real-time activity feed
4. Generate reports

### Quick Scan

```bash
python3 securemesh.py --scan target_network
```

## Project Structure

```
SecureMesh/
├── securemesh.py           # Main CLI application
├── orchestrator.py         # Agent orchestration engine
├── agent_threat_intel.py   # Threat intelligence agent
├── agent_recon.py          # Reconnaissance agent
├── agent_risk_analyst.py   # Risk analysis agent
├── agent_compliance.py     # Compliance assessment agent
├── mcp_protocol.py         # MCP protocol implementation
├── mcp_vuln_scanner.py     # MCP vulnerability scanning tools
├── mcp_threat_intel.py     # MCP threat intelligence tools
├── mcp_compliance.py       # MCP compliance assessment tools
├── mcp_asset_inventory.py  # MCP asset inventory tools
├── a2a_protocol.py         # Agent-to-Agent protocol
├── live_scanner.py         # Live scanning capabilities
├── live_intel.py           # Live intelligence feeds
├── security_data.py        # CVE database and security data
├── activity_feed.py        # Real-time activity monitoring
├── report_generators.py    # HTML and JSON report generation
└── requirements.txt        # Python dependencies
```

## Frameworks Supported

| Framework | Coverage |
|-----------|----------|
| NIST CSF 2.0 | Full |
| ISO 27001:2022 | Full |
| CIS Controls v8 | Full |
| NIST SP 800-53 | Core controls |
| SOC 2 | Trust Service Criteria |

## Author

**Akintade Akinokun**
- LinkedIn: [linkedin.com/in/akintadeakins](https://linkedin.com/in/akintadeakins)
- GitHub: [github.com/atkens4real2000-sudo](https://github.com/atkens4real2000-sudo)

## License

MIT License
