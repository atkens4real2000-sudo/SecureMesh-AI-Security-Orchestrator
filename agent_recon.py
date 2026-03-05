"""
SecureMesh -- RECON A2A Agent.

Network Reconnaissance & Vulnerability Discovery agent for the SecureMesh
Enterprise AI Security Orchestrator.  Subclasses ``A2AAgent`` from the
companion ``a2a_protocol`` module and connects to two MCP servers:

* **mcp_vuln_scanner** -- port scanning, service detection, CVE lookup,
  vulnerability correlation, and risk-score assessment.
* **mcp_asset_inventory** -- asset listing, subnet discovery, criticality
  assessment, attack-surface analysis, and topology mapping.

The agent advertises three skills via its Agent Card:
    1. ``network-scan``   -- Port scanning and service detection.
    2. ``vuln-discovery``  -- Vulnerability identification and CVE correlation.
    3. ``attack-surface``  -- Full attack-surface analysis with topology.

All communication follows the A2A (Agent-to-Agent) protocol using JSON-RPC
2.0.  MCP tool calls are made via in-process ``MCPClient`` instances.

Requires only the Python standard library (no pip dependencies).

Author: Akintade Akinokun
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Path setup -- ensure sibling modules are importable when run directly
# ---------------------------------------------------------------------------

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from a2a_protocol import (  # noqa: E402
    A2AAgent,
    A2AClient,
    AgentCard,
    AgentSkill,
    AgentCapabilities,
    Message,
    MessagePart,
    A2ATask,
    TaskStatus,
    Artifact,
    TASK_SUBMITTED,
    TASK_WORKING,
    TASK_COMPLETED,
    TASK_FAILED,
    create_agent_card,
    create_security_skill,
    create_task,
)
from mcp_protocol import MCPServer, MCPClient  # noqa: E402

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Agent Card
# ---------------------------------------------------------------------------

RECON_CARD: AgentCard = create_agent_card(
    name="RECON",
    description="Network Reconnaissance & Vulnerability Discovery Agent",
    skills=[
        create_security_skill(
            "network-scan",
            "Network Scanning",
            "Port scan and service detection across network segments",
            tags=["recon", "scanning", "network"],
            examples=[
                "Scan 10.0.1.0/24 for open ports",
                "Discover services on 10.0.1.5",
            ],
        ),
        create_security_skill(
            "vuln-discovery",
            "Vulnerability Discovery",
            "Identify and correlate vulnerabilities with CVE database",
            tags=["recon", "vulnerability", "cve"],
            examples=[
                "Find vulnerabilities on scanned hosts",
                "Look up CVE-2024-3400",
            ],
        ),
        create_security_skill(
            "attack-surface",
            "Attack Surface Analysis",
            "Map the full attack surface including exposed services and high-risk assets",
            tags=["recon", "attack-surface", "risk"],
            examples=[
                "Generate attack surface report",
                "Assess network exposure",
            ],
        ),
    ],
    version="1.0.0",
)


# =========================================================================
#  ReconAgent
# =========================================================================

class ReconAgent(A2AAgent):
    """Network Reconnaissance & Vulnerability Discovery Agent.

    Performs automated network reconnaissance by coordinating two MCP servers:
    the vulnerability scanner (port scanning, CVE lookup, risk scoring) and
    the asset inventory (subnet discovery, topology mapping, criticality
    assessment).  Results are returned as structured A2A artifacts attached
    to the originating task.

    Attributes
    ----------
    COLOR : str
        ANSI escape code for cyan terminal output.
    RESET : str
        ANSI reset escape code.
    """

    COLOR: str = "\033[96m"
    RESET: str = "\033[0m"

    # -- Lifecycle -----------------------------------------------------------

    def __init__(self, feed: Any = None) -> None:
        """Initialise the RECON agent.

        Parameters
        ----------
        feed : optional
            An ``ActivityFeed`` instance (or compatible object) for logging
            events to the shared activity stream.  May be ``None``.
        """
        super().__init__(RECON_CARD, feed=feed)
        self._scan_results: Dict[str, Dict[str, Any]] = {}
        self._vuln_results: Dict[str, Dict[str, Any]] = {}
        self._print_status("RECON agent initialised")

    def setup_mcp(self) -> None:
        """Create and connect the two MCP servers this agent depends on.

        Imports the ``mcp_vuln_scanner`` and ``mcp_asset_inventory`` modules,
        creates MCPClient wrappers around their server instances, and
        registers them via :meth:`connect_mcp`.

        Raises
        ------
        RuntimeError
            If either MCP server module cannot be imported or initialised.
        """
        self._print_status("Connecting MCP servers ...")

        # --- Vulnerability Scanner ---
        try:
            from mcp_vuln_scanner import create_vuln_scan_server
            vuln_server = create_vuln_scan_server()
            vuln_client = MCPClient(server_instance=vuln_server)
            vuln_client.initialize()
            self.connect_mcp("mcp_vuln_scanner", vuln_client)
            vuln_tools = vuln_client.list_tools()
            tool_names = ", ".join(t.name for t in vuln_tools)
            self._print_status(
                "mcp_vuln_scanner connected (" + str(len(vuln_tools))
                + " tools: " + tool_names + ")"
            )
        except Exception as exc:
            msg = "Failed to connect mcp_vuln_scanner: " + str(exc)
            logger.error(msg)
            raise RuntimeError(msg) from exc

        # --- Asset Inventory ---
        try:
            import mcp_asset_inventory
            asset_server = mcp_asset_inventory.server
            asset_client = MCPClient(server_instance=asset_server)
            asset_client.initialize()
            self.connect_mcp("mcp_asset_inventory", asset_client)
            asset_tools = asset_client.list_tools()
            tool_names = ", ".join(t.name for t in asset_tools)
            self._print_status(
                "mcp_asset_inventory connected (" + str(len(asset_tools))
                + " tools: " + tool_names + ")"
            )
        except Exception as exc:
            msg = "Failed to connect mcp_asset_inventory: " + str(exc)
            logger.error(msg)
            raise RuntimeError(msg) from exc

        self._print_status("All MCP servers connected successfully")

    # -- A2A task processor (abstract method implementation) -----------------

    def process_task(self, task: A2ATask) -> A2ATask:
        """Route an incoming A2A task to the appropriate skill handler.

        The method extracts the text content from the task message and
        uses keyword matching to determine which handler should process
        the request.  Routing priority:

        1. **CVE lookup** -- message contains a CVE identifier pattern.
        2. **Attack surface** -- message contains 'attack surface' or
           'attack-surface' or 'exposure'.
        3. **Vulnerability discovery** -- message contains 'vuln' or
           'vulnerability'.
        4. **Network scan** -- default when a target IP/subnet is found.

        Parameters
        ----------
        task : A2ATask
            The task in ``working`` state.

        Returns
        -------
        A2ATask
            The same task with status updated to ``completed`` or
            ``failed`` and artifacts attached.
        """
        self._feed_log(
            "recon_process",
            "RECON processing task " + task.id,
            data={"task_id": task.id},
        )

        # Extract the text from the most recent user message
        message_text = self._extract_message_text(task)
        if not message_text:
            task.update_status(
                TASK_FAILED,
                Message.text("agent", "No text content found in task message."),
            )
            return task

        message_lower = message_text.lower()
        self._print_status("Processing: " + message_text[:80])

        try:
            # Route 1: CVE lookup (highest priority -- very specific request)
            cve_id = self._extract_cve_id(message_text)
            if cve_id:
                return self._handle_cve_lookup(task, cve_id)

            # Route 2: Attack surface analysis
            if self._matches_attack_surface(message_lower):
                return self._handle_attack_surface(task, message_text)

            # Route 3: Network scan -- when "scan" keyword is present with
            # a target IP/CIDR, prioritise network-scan over vuln-discovery
            # even if vulnerability keywords also appear in the message.
            target = self._extract_target(message_text)
            if target and self._matches_network_scan(message_lower):
                return self._handle_network_scan(task, target, message_text)

            # Route 4: Vulnerability discovery
            if self._matches_vuln_discovery(message_lower):
                return self._handle_vuln_discovery(task, target, message_text)

            # Route 5: Network scan (fallback for IP/subnet targets)
            if target:
                return self._handle_network_scan(task, target, message_text)

            # No matching route -- generic scan attempt
            return self._handle_generic_recon(task, message_text)

        except Exception as exc:
            error_msg = "RECON processing error: " + str(exc)
            logger.exception(error_msg)
            self._print_status("ERROR: " + str(exc))
            task.update_status(
                TASK_FAILED,
                Message.text("agent", error_msg),
            )
            return task

    # =====================================================================
    #  Skill Handlers
    # =====================================================================

    def _handle_network_scan(
        self, task: A2ATask, target: str, message_text: str
    ) -> A2ATask:
        """Perform a comprehensive network scan on the given target.

        Steps
        -----
        1. Discover subnet via ``mcp_asset_inventory.discover_subnet``.
        2. Scan ports on each discovered host via
           ``mcp_vuln_scanner.scan_ports``.
        3. Detect services on hosts with notable open ports via
           ``mcp_vuln_scanner.detect_services``.
        4. Correlate vulnerabilities via ``mcp_vuln_scanner.correlate_vulns``.
        5. Assess risk score via ``mcp_vuln_scanner.assess_risk_score``.
        6. Build and attach a comprehensive scan-results artifact.

        Parameters
        ----------
        task : A2ATask
            The task being processed.
        target : str
            IP address or CIDR subnet to scan.
        message_text : str
            Original user message for context.

        Returns
        -------
        A2ATask
            Task updated with scan artifacts and completed status.
        """
        self._print_status("Network scan starting for: " + target)
        scan_start = time.monotonic()
        results: Dict[str, Any] = {
            "type": "network_scan",
            "target": target,
            "hosts": [],
            "total_open_ports": 0,
            "total_services": 0,
            "total_vulnerabilities": 0,
            "risk_summary": {},
        }

        # Step 1: Subnet discovery (if target is a CIDR range)
        discovered_hosts: List[Dict[str, Any]] = []
        if "/" in target:
            self._print_status("Step 1: Discovering subnet " + target)
            discovery = self._safe_mcp_call(
                "mcp_asset_inventory", "discover_subnet", {"subnet": target}
            )
            if discovery:
                discovered_hosts = discovery.get("hosts", [])
                results["hosts_discovered"] = len(discovered_hosts)
                self._print_status(
                    "  Discovered " + str(len(discovered_hosts)) + " hosts"
                )
        else:
            # Single host -- treat it as the only target
            discovered_hosts = [{"ip": target, "hostname": "target-host"}]
            results["hosts_discovered"] = 1

        # Step 1b: Host discovery (ping)
        self._print_status("Step 1b: Host discovery on " + target)
        host_alive = self._safe_mcp_call(
            "mcp_vuln_scanner", "host_discover", {"target": target}
        )
        if host_alive:
            results["host_discovery"] = host_alive
            if host_alive.get("is_alive"):
                self._print_status(
                    "  Host is UP (method: " + str(host_alive.get("method", "unknown"))
                    + ", latency: " + str(host_alive.get("latency_ms", "?")) + "ms)"
                )
            else:
                self._print_status("  Host appears DOWN — continuing scan anyway")

        # Step 1c: OS fingerprinting
        self._print_status("Step 1c: OS fingerprinting on " + target)
        os_result = self._safe_mcp_call(
            "mcp_vuln_scanner", "os_detect", {"target": target}
        )
        if os_result:
            results["os_detection"] = os_result
            os_guess = os_result.get("os_guess", "Unknown")
            confidence = os_result.get("confidence", "low")
            self._print_status("  OS: " + os_guess + " (confidence: " + confidence + ")")

        # Step 1d: Traceroute
        self._print_status("Step 1d: Tracing route to " + target)
        trace_result = self._safe_mcp_call(
            "mcp_vuln_scanner", "trace_route", {"target": target}
        )
        if trace_result:
            results["traceroute"] = trace_result
            total_hops = trace_result.get("total_hops", 0)
            reached = trace_result.get("destination_reached", False)
            self._print_status(
                "  Route: " + str(total_hops) + " hops"
                + (" (destination reached)" if reached else " (destination not reached)")
            )

        # Step 2: Port scan on each discovered host (limit to first 8)
        scan_targets = discovered_hosts[:8]
        all_port_results: List[Dict[str, Any]] = []
        for host in scan_targets:
            host_ip = host.get("ip", "")
            if not host_ip:
                continue
            self._print_status("Step 2: Scanning ports on " + host_ip)
            port_data = self._safe_mcp_call(
                "mcp_vuln_scanner", "scan_ports", {"target": host_ip}
            )
            if port_data:
                open_count = port_data.get("open_ports_count", 0)
                results["total_open_ports"] += open_count
                host_result = {
                    "ip": host_ip,
                    "hostname": host.get("hostname", "unknown"),
                    "open_ports_count": open_count,
                    "open_ports": port_data.get("open_ports", []),
                    "scan_time_ms": port_data.get("scan_time_ms", 0),
                }
                all_port_results.append(host_result)

        results["port_scan_results"] = all_port_results

        # Step 3: Service detection on hosts with open ports
        service_results: List[Dict[str, Any]] = []
        interesting_hosts = [
            h for h in all_port_results if h.get("open_ports_count", 0) > 0
        ]
        for host in interesting_hosts[:5]:
            host_ip = host["ip"]
            self._print_status("Step 3: Detecting services on " + host_ip)
            svc_data = self._safe_mcp_call(
                "mcp_vuln_scanner", "detect_services", {"target": host_ip}
            )
            if svc_data:
                svc_count = svc_data.get("services_detected", 0)
                results["total_services"] += svc_count
                service_results.append({
                    "ip": host_ip,
                    "services_detected": svc_count,
                    "services": svc_data.get("services", []),
                })

        results["service_detection"] = service_results

        # Step 4: Vulnerability correlation on interesting hosts
        vuln_results: List[Dict[str, Any]] = []
        for host in interesting_hosts[:5]:
            host_ip = host["ip"]
            self._print_status("Step 4: Correlating vulns on " + host_ip)
            corr_data = self._safe_mcp_call(
                "mcp_vuln_scanner", "correlate_vulns", {"target": host_ip}
            )
            if corr_data:
                total_v = corr_data.get("total_vulns", 0)
                results["total_vulnerabilities"] += total_v
                vuln_results.append({
                    "ip": host_ip,
                    "total_vulns": total_v,
                    "critical": corr_data.get("critical", 0),
                    "high": corr_data.get("high", 0),
                    "medium": corr_data.get("medium", 0),
                    "low": corr_data.get("low", 0),
                    "findings": corr_data.get("findings", []),
                })

        results["vulnerability_correlation"] = vuln_results

        # Step 5b: UDP port scan
        self._print_status("Step 5b: UDP scanning " + target)
        udp_result = self._safe_mcp_call(
            "mcp_vuln_scanner", "udp_scan_ports", {"target": target}
        )
        if udp_result:
            results["udp_scan"] = udp_result
            udp_open = udp_result.get("open", 0)
            udp_filtered = udp_result.get("open_or_filtered", 0)
            self._print_status(
                "  UDP: " + str(udp_open) + " open, "
                + str(udp_filtered) + " open|filtered"
            )

        # Step 5: Risk assessment on the primary target
        primary_ip = scan_targets[0].get("ip", target) if scan_targets else target
        self._print_status("Step 5: Assessing risk for " + primary_ip)
        risk_data = self._safe_mcp_call(
            "mcp_vuln_scanner", "assess_risk_score", {"target": primary_ip}
        )
        if risk_data:
            results["risk_summary"] = {
                "target": primary_ip,
                "risk_score": risk_data.get("risk_score", 0),
                "risk_grade": risk_data.get("risk_grade", "?"),
                "severity_breakdown": risk_data.get("severity_breakdown", {}),
                "recommendations": risk_data.get("recommendations", []),
                "asset_info": risk_data.get("asset_info"),
            }

        # Add new recon data to results
        if results.get("os_detection"):
            results["os_info"] = {
                "os_guess": results["os_detection"].get("os_guess", "Unknown"),
                "confidence": results["os_detection"].get("confidence", "low"),
                "ttl": results["os_detection"].get("ttl"),
            }
        if results.get("udp_scan"):
            results["udp_summary"] = {
                "total_scanned": results["udp_scan"].get("total_scanned", 0),
                "open": results["udp_scan"].get("open", 0),
                "open_or_filtered": results["udp_scan"].get("open_or_filtered", 0),
                "services": [
                    s.get("service", "unknown")
                    for s in results["udp_scan"].get("open_services", [])
                ],
            }
        if results.get("traceroute"):
            results["route_info"] = {
                "total_hops": results["traceroute"].get("total_hops", 0),
                "destination_reached": results["traceroute"].get("destination_reached", False),
            }

        # Finalize timing
        elapsed = time.monotonic() - scan_start
        results["scan_duration_seconds"] = round(elapsed, 2)

        # Cache results
        self._scan_results[target] = results

        # Build summary text
        summary = self._build_scan_summary(results)

        # Attach artifacts
        task.add_artifact(Artifact.from_data(
            "network-scan-results",
            results,
            description="Comprehensive network scan results for " + target,
        ))
        task.add_artifact(Artifact.from_text(
            "network-scan-summary",
            summary,
            description="Human-readable scan summary for " + target,
        ))

        # Complete the task
        task.update_status(
            TASK_COMPLETED,
            Message.text("agent", summary),
        )
        self._print_status("Network scan complete for " + target)
        return task

    def _handle_vuln_discovery(
        self, task: A2ATask, target: str, message_text: str
    ) -> A2ATask:
        """Perform focused vulnerability discovery on a specific target.

        Steps
        -----
        1. Port scan the target via ``mcp_vuln_scanner.scan_ports``.
        2. Correlate vulnerabilities via ``mcp_vuln_scanner.correlate_vulns``.
        3. For critical and high severity CVEs, perform full lookup via
           ``mcp_vuln_scanner.lookup_cve``.
        4. Build a detailed vulnerability report artifact.

        Parameters
        ----------
        task : A2ATask
            The task being processed.
        target : str
            IP address to scan.  Falls back to a default if empty.
        message_text : str
            Original user message for context.

        Returns
        -------
        A2ATask
            Task with vulnerability report artifacts and completed status.
        """
        if not target:
            target = "10.0.1.10"
        self._print_status("Vulnerability discovery starting for: " + target)
        vuln_start = time.monotonic()

        report: Dict[str, Any] = {
            "type": "vulnerability_report",
            "target": target,
        }

        # Step 1: Port scan
        self._print_status("Step 1: Scanning ports on " + target)
        port_data = self._safe_mcp_call(
            "mcp_vuln_scanner", "scan_ports", {"target": target}
        )
        if port_data:
            report["open_ports_count"] = port_data.get("open_ports_count", 0)
            report["open_ports"] = port_data.get("open_ports", [])
        else:
            report["open_ports_count"] = 0
            report["open_ports"] = []

        # Step 2: Correlate vulnerabilities
        self._print_status("Step 2: Correlating vulnerabilities on " + target)
        corr_data = self._safe_mcp_call(
            "mcp_vuln_scanner", "correlate_vulns", {"target": target}
        )
        if corr_data:
            report["total_vulnerabilities"] = corr_data.get("total_vulns", 0)
            report["severity_counts"] = {
                "critical": corr_data.get("critical", 0),
                "high": corr_data.get("high", 0),
                "medium": corr_data.get("medium", 0),
                "low": corr_data.get("low", 0),
            }
            report["findings"] = corr_data.get("findings", [])
        else:
            report["total_vulnerabilities"] = 0
            report["severity_counts"] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            report["findings"] = []

        # Step 3: Detailed CVE lookups for critical/high findings
        self._print_status("Step 3: Looking up critical and high CVEs")
        detailed_cves: List[Dict[str, Any]] = []
        cve_ids_seen: set = set()
        for finding in report.get("findings", []):
            for cve_entry in finding.get("cves", []):
                sev = cve_entry.get("severity", "")
                cve_id = cve_entry.get("cve_id", "")
                if sev in ("CRITICAL", "HIGH") and cve_id and cve_id not in cve_ids_seen:
                    cve_ids_seen.add(cve_id)
                    self._print_status("  Looking up " + cve_id)
                    cve_detail = self._safe_mcp_call(
                        "mcp_vuln_scanner", "lookup_cve", {"cve_id": cve_id}
                    )
                    if cve_detail and cve_detail.get("found"):
                        detailed_cves.append(cve_detail)
        report["detailed_cves"] = detailed_cves

        # Step 4: Risk assessment
        self._print_status("Step 4: Assessing risk score")
        risk_data = self._safe_mcp_call(
            "mcp_vuln_scanner", "assess_risk_score", {"target": target}
        )
        if risk_data:
            report["risk_score"] = risk_data.get("risk_score", 0)
            report["risk_grade"] = risk_data.get("risk_grade", "?")
            report["recommendations"] = risk_data.get("recommendations", [])
        else:
            report["risk_score"] = 0
            report["risk_grade"] = "?"
            report["recommendations"] = []

        # Timing
        elapsed = time.monotonic() - vuln_start
        report["scan_duration_seconds"] = round(elapsed, 2)

        # Cache
        self._vuln_results[target] = report

        # Build summary
        summary = self._build_vuln_summary(report)

        # Attach artifacts
        task.add_artifact(Artifact.from_data(
            "vulnerability-report",
            report,
            description="Vulnerability discovery report for " + target,
        ))
        task.add_artifact(Artifact.from_text(
            "vulnerability-summary",
            summary,
            description="Human-readable vulnerability summary for " + target,
        ))

        task.update_status(
            TASK_COMPLETED,
            Message.text("agent", summary),
        )
        self._print_status("Vulnerability discovery complete for " + target)
        return task

    def _handle_attack_surface(
        self, task: A2ATask, message_text: str
    ) -> A2ATask:
        """Perform a full attack surface analysis across the organisation.

        Steps
        -----
        1. List all assets via ``mcp_asset_inventory.list_assets``.
        2. Get attack surface via ``mcp_asset_inventory.get_attack_surface``.
        3. Port scan high-criticality assets via
           ``mcp_vuln_scanner.scan_ports``.
        4. Correlate vulnerabilities across all scanned hosts.
        5. Assess overall risk score.
        6. Generate topology map via
           ``mcp_asset_inventory.generate_topology_map``.
        7. Compile and attach a comprehensive attack-surface artifact.

        Parameters
        ----------
        task : A2ATask
            The task being processed.
        message_text : str
            Original user message for context.

        Returns
        -------
        A2ATask
            Task with attack-surface artifacts and completed status.
        """
        self._print_status("Attack surface analysis starting ...")
        analysis_start = time.monotonic()

        report: Dict[str, Any] = {
            "type": "attack_surface_analysis",
        }

        # Step 1: List all assets
        self._print_status("Step 1: Enumerating all assets")
        asset_data = self._safe_mcp_call(
            "mcp_asset_inventory", "list_assets", {}
        )
        if asset_data:
            report["total_assets"] = asset_data.get("total_assets", 0)
            report["asset_inventory"] = asset_data.get("assets", [])
            self._print_status(
                "  Found " + str(report["total_assets"]) + " assets in inventory"
            )
        else:
            report["total_assets"] = 0
            report["asset_inventory"] = []

        # Step 2: Attack surface calculation
        self._print_status("Step 2: Calculating attack surface")
        attack_data = self._safe_mcp_call(
            "mcp_asset_inventory", "get_attack_surface", {"scope": "all"}
        )
        if attack_data:
            report["attack_surface_score"] = attack_data.get("attack_surface_score", 0)
            report["total_services"] = attack_data.get("total_services", 0)
            report["exposed_ports"] = attack_data.get("exposed_ports", [])
            report["high_risk_services"] = attack_data.get("high_risk_services", [])
            report["surface_recommendations"] = attack_data.get("recommendations", [])
            self._print_status(
                "  Attack surface score: "
                + str(report["attack_surface_score"])
            )
        else:
            report["attack_surface_score"] = 0
            report["total_services"] = 0
            report["exposed_ports"] = []
            report["high_risk_services"] = []
            report["surface_recommendations"] = []

        # Step 3: Scan high-criticality assets
        self._print_status("Step 3: Scanning high-criticality assets")
        critical_assets = self._filter_critical_assets(report.get("asset_inventory", []))
        host_scan_results: List[Dict[str, Any]] = []
        for asset in critical_assets[:5]:
            ip = asset.get("ip_address", "")
            hostname = asset.get("hostname", "unknown")
            if not ip:
                continue
            self._print_status("  Scanning " + hostname + " (" + ip + ")")
            port_data = self._safe_mcp_call(
                "mcp_vuln_scanner", "scan_ports", {"target": ip}
            )
            if port_data:
                host_scan_results.append({
                    "ip": ip,
                    "hostname": hostname,
                    "criticality": asset.get("criticality", "unknown"),
                    "open_ports_count": port_data.get("open_ports_count", 0),
                    "open_ports": port_data.get("open_ports", []),
                })
        report["critical_asset_scans"] = host_scan_results

        # Step 4: Vulnerability correlation across scanned hosts
        self._print_status("Step 4: Correlating vulnerabilities across hosts")
        total_vulns = 0
        aggregate_severity: Dict[str, int] = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
        }
        all_findings: List[Dict[str, Any]] = []
        for scan in host_scan_results:
            ip = scan["ip"]
            corr = self._safe_mcp_call(
                "mcp_vuln_scanner", "correlate_vulns", {"target": ip}
            )
            if corr:
                v_count = corr.get("total_vulns", 0)
                total_vulns += v_count
                aggregate_severity["CRITICAL"] += corr.get("critical", 0)
                aggregate_severity["HIGH"] += corr.get("high", 0)
                aggregate_severity["MEDIUM"] += corr.get("medium", 0)
                aggregate_severity["LOW"] += corr.get("low", 0)
                for finding in corr.get("findings", []):
                    finding["host_ip"] = ip
                    finding["hostname"] = scan.get("hostname", "unknown")
                    all_findings.append(finding)

        report["total_vulnerabilities"] = total_vulns
        report["aggregate_severity"] = aggregate_severity
        report["all_findings"] = all_findings

        # Step 5: Overall risk assessment (use the first critical asset)
        self._print_status("Step 5: Computing aggregate risk score")
        if host_scan_results:
            primary_ip = host_scan_results[0]["ip"]
            risk_data = self._safe_mcp_call(
                "mcp_vuln_scanner", "assess_risk_score", {"target": primary_ip}
            )
            if risk_data:
                report["risk_score"] = risk_data.get("risk_score", 0)
                report["risk_grade"] = risk_data.get("risk_grade", "?")
                report["risk_recommendations"] = risk_data.get("recommendations", [])
            else:
                report["risk_score"] = 0
                report["risk_grade"] = "?"
                report["risk_recommendations"] = []
        else:
            report["risk_score"] = 0
            report["risk_grade"] = "N/A"
            report["risk_recommendations"] = []

        # Step 6: Topology map
        self._print_status("Step 6: Generating topology map")
        topo_data = self._safe_mcp_call(
            "mcp_asset_inventory", "generate_topology_map", {"format": "text"}
        )
        if topo_data:
            report["topology_zones"] = topo_data.get("zones", [])
            report["topology_connections"] = topo_data.get("connections", [])
            report["topology_map"] = topo_data.get("text_map", "")
        else:
            report["topology_zones"] = []
            report["topology_connections"] = []
            report["topology_map"] = ""

        # Timing
        elapsed = time.monotonic() - analysis_start
        report["analysis_duration_seconds"] = round(elapsed, 2)

        # Build summary
        summary = self._build_attack_surface_summary(report)

        # Attach artifacts
        task.add_artifact(Artifact.from_data(
            "attack-surface-report",
            report,
            description="Comprehensive attack surface analysis report",
        ))
        task.add_artifact(Artifact.from_text(
            "attack-surface-summary",
            summary,
            description="Human-readable attack surface summary",
        ))
        if report.get("topology_map"):
            task.add_artifact(Artifact.from_text(
                "topology-map",
                report["topology_map"],
                description="ASCII network topology map",
            ))

        task.update_status(
            TASK_COMPLETED,
            Message.text("agent", summary),
        )
        self._print_status("Attack surface analysis complete")
        return task

    def _handle_cve_lookup(self, task: A2ATask, cve_id: str) -> A2ATask:
        """Look up a specific CVE by identifier.

        Calls ``mcp_vuln_scanner.lookup_cve`` and attaches the result
        as a structured artifact.

        Parameters
        ----------
        task : A2ATask
            The task being processed.
        cve_id : str
            The CVE identifier (e.g. ``CVE-2024-3400``).

        Returns
        -------
        A2ATask
            Task with CVE detail artifact and completed status.
        """
        self._print_status("CVE lookup: " + cve_id)

        cve_data = self._safe_mcp_call(
            "mcp_vuln_scanner", "lookup_cve", {"cve_id": cve_id}
        )

        if cve_data is None:
            task.update_status(
                TASK_FAILED,
                Message.text("agent", "CVE lookup failed for " + cve_id),
            )
            return task

        # Also search for related vulnerabilities by keyword
        related: List[Dict[str, Any]] = []
        if cve_data.get("found"):
            product = cve_data.get("affected_product", "")
            if product:
                search_result = self._safe_mcp_call(
                    "mcp_vuln_scanner",
                    "search_vulnerabilities",
                    {"keyword": product},
                )
                if search_result:
                    for r in search_result.get("results", []):
                        if r.get("cve_id") != cve_id:
                            related.append(r)

        result: Dict[str, Any] = {
            "type": "cve_lookup",
            "cve_id": cve_id,
            "details": cve_data,
            "related_cves": related[:5],
        }

        summary = self._build_cve_summary(cve_data, related[:5])

        task.add_artifact(Artifact.from_data(
            "cve-details",
            result,
            description="CVE lookup result for " + cve_id,
        ))
        task.add_artifact(Artifact.from_text(
            "cve-summary",
            summary,
            description="Human-readable CVE summary for " + cve_id,
        ))

        task.update_status(
            TASK_COMPLETED,
            Message.text("agent", summary),
        )
        self._print_status("CVE lookup complete: " + cve_id)
        return task

    def _handle_generic_recon(
        self, task: A2ATask, message_text: str
    ) -> A2ATask:
        """Handle a reconnaissance request that did not match specific routes.

        Falls back to a general asset enumeration and keyword-based
        vulnerability search derived from the message text.

        Parameters
        ----------
        task : A2ATask
            The task being processed.
        message_text : str
            Original user message.

        Returns
        -------
        A2ATask
            Task with generic recon artifacts and completed status.
        """
        self._print_status("Generic recon for: " + message_text[:60])

        report: Dict[str, Any] = {
            "type": "generic_recon",
            "query": message_text,
        }

        # List all assets as a baseline
        asset_data = self._safe_mcp_call(
            "mcp_asset_inventory", "list_assets", {}
        )
        if asset_data:
            report["assets"] = asset_data.get("assets", [])
            report["total_assets"] = asset_data.get("total_assets", 0)

        # Try a keyword search against the CVE database
        keywords = self._extract_keywords(message_text)
        if keywords:
            search_word = keywords[0]
            search_result = self._safe_mcp_call(
                "mcp_vuln_scanner",
                "search_vulnerabilities",
                {"keyword": search_word},
            )
            if search_result:
                report["vuln_search"] = {
                    "keyword": search_word,
                    "results": search_result.get("results", []),
                }

        summary_lines = [
            "RECON Generic Reconnaissance Report",
            "=" * 40,
            "Query: " + message_text,
            "Assets in inventory: " + str(report.get("total_assets", 0)),
        ]
        vuln_search = report.get("vuln_search", {})
        if vuln_search:
            result_count = len(vuln_search.get("results", []))
            summary_lines.append(
                "CVE search for '" + vuln_search["keyword"] + "': "
                + str(result_count) + " results"
            )
        summary = "\n".join(summary_lines)

        task.add_artifact(Artifact.from_data(
            "generic-recon-report",
            report,
            description="Generic reconnaissance report",
        ))
        task.add_artifact(Artifact.from_text(
            "generic-recon-summary",
            summary,
            description="Human-readable generic recon summary",
        ))

        task.update_status(
            TASK_COMPLETED,
            Message.text("agent", summary),
        )
        return task

    # =====================================================================
    #  MCP Helper -- safe call wrapper
    # =====================================================================

    def _safe_mcp_call(
        self,
        server_name: str,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Call an MCP tool and return parsed JSON, or ``None`` on failure.

        This is a convenience wrapper around :meth:`call_mcp_tool` that
        catches exceptions, parses the ``MCPToolResult.content`` JSON
        string, and logs errors without propagating them.

        Parameters
        ----------
        server_name : str
            Name of the connected MCP server.
        tool_name : str
            Name of the tool to invoke.
        arguments : dict
            Arguments to pass to the tool.

        Returns
        -------
        dict or None
            Parsed JSON result, or ``None`` if the call failed.
        """
        try:
            raw = self.call_mcp_tool(server_name, tool_name, arguments)
            # call_mcp_tool wraps non-dict results as {"result": value}
            if isinstance(raw, dict) and "result" in raw:
                inner = raw["result"]
                # MCPToolResult has .content (JSON string) and .is_error
                if hasattr(inner, "is_error") and inner.is_error:
                    self._print_status(
                        "  MCP error: " + server_name + "." + tool_name
                        + " -- " + str(getattr(inner, "error_message", "unknown"))
                    )
                    return None
                if hasattr(inner, "content"):
                    content_str = inner.content
                    if content_str:
                        return json.loads(content_str)
                    return None
                # If inner is already a dict, return it
                if isinstance(inner, dict):
                    return inner
            # If raw is itself a parsed dict (shouldn't happen but safety)
            if isinstance(raw, dict):
                return raw
            return None
        except Exception as exc:
            self._print_status(
                "  MCP call failed: " + server_name + "." + tool_name
                + " -- " + str(exc)
            )
            logger.warning(
                "MCP call %s.%s failed: %s", server_name, tool_name, exc
            )
            return None

    # =====================================================================
    #  Text Extraction and Parsing Helpers
    # =====================================================================

    def _extract_message_text(self, task: A2ATask) -> str:
        """Extract the concatenated text content from the most recent message.

        Parameters
        ----------
        task : A2ATask
            Task containing messages.

        Returns
        -------
        str
            The extracted text, or an empty string if none found.
        """
        if not task.messages:
            return ""
        # Use the most recent user message if available
        for msg in reversed(task.messages):
            if msg.role == "user":
                return msg.get_text()
        # Fallback to any message
        return task.messages[-1].get_text()

    def _extract_target(self, text: str) -> str:
        """Extract an IP address, CIDR subnet, or hostname from a text string.

        Searches for patterns like ``10.0.1.0/24``, ``192.168.1.5``,
        or ``scanme.nmap.org``.

        Parameters
        ----------
        text : str
            Input text to search.

        Returns
        -------
        str
            The first matched target, or an empty string if none found.
        """
        # Match CIDR notation first (e.g. 10.0.1.0/24)
        cidr_match = re.search(
            r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\b", text
        )
        if cidr_match:
            return cidr_match.group(1)

        # Match plain IP address
        ip_match = re.search(
            r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", text
        )
        if ip_match:
            return ip_match.group(1)

        # Match hostname (e.g. scanme.nmap.org, server.example.com)
        hostname_match = re.search(
            r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
            r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"
            r"\.[a-zA-Z]{2,})\b",
            text,
        )
        if hostname_match:
            candidate = hostname_match.group(1)
            # Exclude common words that look like domains
            skip = {"target.com", "example.com", "test.com"}
            if candidate.lower() not in skip:
                return candidate

        return ""

    def _extract_cve_id(self, text: str) -> str:
        """Extract a CVE identifier from a text string.

        Matches patterns like ``CVE-2024-3400`` (case-insensitive).

        Parameters
        ----------
        text : str
            Input text to search.

        Returns
        -------
        str
            The matched CVE ID in uppercase, or an empty string.
        """
        cve_match = re.search(r"\b(CVE-\d{4}-\d{4,})\b", text, re.IGNORECASE)
        if cve_match:
            return cve_match.group(1).upper()
        return ""

    def _extract_keywords(self, text: str) -> List[str]:
        """Extract meaningful keywords from a text string.

        Removes common stopwords and returns words that are at least
        four characters long.

        Parameters
        ----------
        text : str
            Input text to parse.

        Returns
        -------
        list of str
            Extracted keywords sorted by length (longest first).
        """
        stopwords = {
            "the", "and", "for", "with", "from", "that", "this",
            "have", "will", "what", "when", "where", "which",
            "scan", "find", "look", "show", "list", "get",
            "all", "any", "our", "can", "run", "check",
            "please", "could", "would", "should",
        }
        words = re.findall(r"\b[a-zA-Z]{4,}\b", text.lower())
        keywords = [w for w in words if w not in stopwords]
        # Deduplicate while preserving order
        seen: set = set()
        unique: List[str] = []
        for w in keywords:
            if w not in seen:
                seen.add(w)
                unique.append(w)
        # Sort by length descending for better search relevance
        unique.sort(key=len, reverse=True)
        return unique

    # =====================================================================
    #  Keyword Matching Helpers
    # =====================================================================

    @staticmethod
    def _matches_network_scan(text_lower: str) -> bool:
        """Return True if the text indicates a network scan request.

        Parameters
        ----------
        text_lower : str
            Lowercased message text.

        Returns
        -------
        bool
        """
        indicators = [
            "scan",
            "port scan",
            "network scan",
            "discover services",
            "open ports",
            "enumerate",
            "recon",
            "reconnaissance",
        ]
        return any(ind in text_lower for ind in indicators)

    @staticmethod
    def _matches_attack_surface(text_lower: str) -> bool:
        """Return True if the text indicates an attack surface request.

        Parameters
        ----------
        text_lower : str
            Lowercased message text.

        Returns
        -------
        bool
        """
        indicators = [
            "attack surface",
            "attack-surface",
            "exposure",
            "full surface",
            "surface analysis",
            "surface report",
            "topology",
            "map the network",
        ]
        return any(ind in text_lower for ind in indicators)

    @staticmethod
    def _matches_vuln_discovery(text_lower: str) -> bool:
        """Return True if the text indicates a vulnerability discovery request.

        Parameters
        ----------
        text_lower : str
            Lowercased message text.

        Returns
        -------
        bool
        """
        indicators = [
            "vuln",
            "vulnerability",
            "vulnerabilities",
            "cve",
            "exploit",
            "weakness",
            "security issue",
            "security flaw",
        ]
        return any(ind in text_lower for ind in indicators)

    # =====================================================================
    #  Asset Filtering Helpers
    # =====================================================================

    @staticmethod
    def _filter_critical_assets(
        assets: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Filter and return assets with critical or high criticality.

        Parameters
        ----------
        assets : list of dict
            Asset dicts from the inventory.

        Returns
        -------
        list of dict
            Filtered list, sorted with 'critical' assets first.
        """
        priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        critical = [
            a for a in assets
            if a.get("criticality", "").lower() in ("critical", "high")
        ]
        critical.sort(
            key=lambda a: priority_order.get(a.get("criticality", "").lower(), 9)
        )
        return critical

    # =====================================================================
    #  Summary Builders
    # =====================================================================

    def _build_scan_summary(self, scan_data: Dict[str, Any]) -> str:
        """Build a human-readable summary of network scan results.

        Parameters
        ----------
        scan_data : dict
            Full scan results dict.

        Returns
        -------
        str
            Formatted multi-line summary string.
        """
        lines: List[str] = []
        lines.append("RECON Network Scan Summary")
        lines.append("=" * 50)
        lines.append("Target: " + str(scan_data.get("target", "unknown")))
        lines.append(
            "Hosts discovered: " + str(scan_data.get("hosts_discovered", 0))
        )
        lines.append(
            "Total open ports: " + str(scan_data.get("total_open_ports", 0))
        )
        lines.append(
            "Total services: " + str(scan_data.get("total_services", 0))
        )
        lines.append(
            "Total vulnerabilities: "
            + str(scan_data.get("total_vulnerabilities", 0))
        )
        duration = scan_data.get("scan_duration_seconds", 0)
        lines.append("Scan duration: " + str(duration) + "s")

        # Port scan highlights
        port_results = scan_data.get("port_scan_results", [])
        if port_results:
            lines.append("")
            lines.append("Host Scan Results:")
            lines.append("-" * 40)
            for host in port_results[:6]:
                ip = host.get("ip", "?")
                hostname = host.get("hostname", "?")
                open_count = host.get("open_ports_count", 0)
                lines.append(
                    "  " + hostname + " (" + ip + "): "
                    + str(open_count) + " open ports"
                )

        # Risk summary
        risk = scan_data.get("risk_summary", {})
        if risk:
            lines.append("")
            lines.append("Risk Assessment:")
            lines.append("-" * 40)
            lines.append(
                "  Score: " + str(risk.get("risk_score", "?"))
                + "/100 (Grade: " + str(risk.get("risk_grade", "?")) + ")"
            )
            breakdown = risk.get("severity_breakdown", {})
            if breakdown:
                bd_parts = []
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                    count = breakdown.get(sev, 0)
                    if count > 0:
                        bd_parts.append(sev + "=" + str(count))
                if bd_parts:
                    lines.append("  Severity: " + ", ".join(bd_parts))

            recs = risk.get("recommendations", [])
            if recs:
                lines.append("")
                lines.append("Recommendations:")
                for i, rec in enumerate(recs[:5]):
                    num = str(i + 1)
                    lines.append("  " + num + ". " + rec)

        return "\n".join(lines)

    def _build_vuln_summary(self, report: Dict[str, Any]) -> str:
        """Build a human-readable vulnerability report summary.

        Parameters
        ----------
        report : dict
            Vulnerability report dict.

        Returns
        -------
        str
            Formatted multi-line summary string.
        """
        lines: List[str] = []
        lines.append("RECON Vulnerability Discovery Report")
        lines.append("=" * 50)
        lines.append("Target: " + str(report.get("target", "unknown")))
        lines.append(
            "Open ports: " + str(report.get("open_ports_count", 0))
        )
        lines.append(
            "Total vulnerabilities: "
            + str(report.get("total_vulnerabilities", 0))
        )

        sev = report.get("severity_counts", {})
        if sev:
            lines.append(
                "Severity: CRITICAL=" + str(sev.get("critical", 0))
                + " HIGH=" + str(sev.get("high", 0))
                + " MEDIUM=" + str(sev.get("medium", 0))
                + " LOW=" + str(sev.get("low", 0))
            )

        lines.append(
            "Risk Score: " + str(report.get("risk_score", "?"))
            + "/100 (Grade: " + str(report.get("risk_grade", "?")) + ")"
        )

        # Detailed CVEs
        detailed = report.get("detailed_cves", [])
        if detailed:
            lines.append("")
            lines.append("Critical/High CVE Details:")
            lines.append("-" * 40)
            for cve in detailed[:8]:
                cve_id = cve.get("cve_id", "?")
                cvss = str(cve.get("cvss_score", "?"))
                sev_label = cve.get("severity", "?")
                desc = cve.get("description", "")[:70]
                lines.append(
                    "  " + cve_id + " (CVSS " + cvss + ", " + sev_label + ")"
                )
                lines.append("    " + desc)

        # Findings by service
        findings = report.get("findings", [])
        if findings:
            lines.append("")
            lines.append("Findings by Service:")
            lines.append("-" * 40)
            for finding in findings[:6]:
                port = str(finding.get("port", "?"))
                svc = finding.get("service", "?")
                cve_count = finding.get("cve_count", 0)
                lines.append(
                    "  Port " + port + " (" + svc + "): "
                    + str(cve_count) + " CVEs"
                )

        # Recommendations
        recs = report.get("recommendations", [])
        if recs:
            lines.append("")
            lines.append("Recommendations:")
            for i, rec in enumerate(recs[:5]):
                num = str(i + 1)
                lines.append("  " + num + ". " + rec)

        return "\n".join(lines)

    def _build_attack_surface_summary(
        self, report: Dict[str, Any]
    ) -> str:
        """Build a human-readable attack surface analysis summary.

        Parameters
        ----------
        report : dict
            Attack surface analysis report dict.

        Returns
        -------
        str
            Formatted multi-line summary string.
        """
        lines: List[str] = []
        lines.append("RECON Attack Surface Analysis")
        lines.append("=" * 50)
        lines.append(
            "Total assets: " + str(report.get("total_assets", 0))
        )
        lines.append(
            "Total services: " + str(report.get("total_services", 0))
        )
        lines.append(
            "Attack surface score: "
            + str(report.get("attack_surface_score", 0))
        )
        lines.append(
            "Total vulnerabilities: "
            + str(report.get("total_vulnerabilities", 0))
        )

        agg = report.get("aggregate_severity", {})
        if agg:
            lines.append(
                "Severity: CRITICAL=" + str(agg.get("CRITICAL", 0))
                + " HIGH=" + str(agg.get("HIGH", 0))
                + " MEDIUM=" + str(agg.get("MEDIUM", 0))
                + " LOW=" + str(agg.get("LOW", 0))
            )

        lines.append(
            "Risk Score: " + str(report.get("risk_score", "?"))
            + "/100 (Grade: " + str(report.get("risk_grade", "?")) + ")"
        )

        # High-risk services
        hr = report.get("high_risk_services", [])
        if hr:
            lines.append("")
            lines.append("High-Risk Services:")
            lines.append("-" * 40)
            for svc in hr[:8]:
                hostname = svc.get("hostname", "?")
                port = str(svc.get("port", "?"))
                name = svc.get("service", "?")
                risk = svc.get("risk_level", "?")
                lines.append(
                    "  " + hostname + ":" + port
                    + " " + name + " [" + risk + "]"
                )

        # Critical asset scan results
        critical_scans = report.get("critical_asset_scans", [])
        if critical_scans:
            lines.append("")
            lines.append("Critical Asset Scans:")
            lines.append("-" * 40)
            for scan in critical_scans[:5]:
                hostname = scan.get("hostname", "?")
                ip = scan.get("ip", "?")
                crit = scan.get("criticality", "?")
                open_count = scan.get("open_ports_count", 0)
                lines.append(
                    "  " + hostname + " (" + ip + ") ["
                    + crit + "]: " + str(open_count) + " open ports"
                )

        # Topology zones
        zones = report.get("topology_zones", [])
        if zones:
            lines.append("")
            lines.append("Network Zones:")
            lines.append("-" * 40)
            for zone in zones:
                name = zone.get("name", "?")
                count = zone.get("asset_count", 0)
                lines.append("  " + name + ": " + str(count) + " assets")

        # Recommendations
        all_recs: List[str] = []
        all_recs.extend(report.get("surface_recommendations", []))
        all_recs.extend(report.get("risk_recommendations", []))
        # Deduplicate
        seen_recs: set = set()
        unique_recs: List[str] = []
        for r in all_recs:
            if r not in seen_recs:
                seen_recs.add(r)
                unique_recs.append(r)
        if unique_recs:
            lines.append("")
            lines.append("Recommendations:")
            for i, rec in enumerate(unique_recs[:7]):
                num = str(i + 1)
                lines.append("  " + num + ". " + rec)

        return "\n".join(lines)

    @staticmethod
    def _build_cve_summary(
        cve_data: Dict[str, Any],
        related: List[Dict[str, Any]],
    ) -> str:
        """Build a human-readable CVE lookup summary.

        Parameters
        ----------
        cve_data : dict
            CVE lookup result from the vulnerability scanner.
        related : list of dict
            Related CVE entries.

        Returns
        -------
        str
            Formatted multi-line summary string.
        """
        lines: List[str] = []
        cve_id = cve_data.get("cve_id", "unknown")
        lines.append("RECON CVE Lookup: " + cve_id)
        lines.append("=" * 50)

        if not cve_data.get("found", False):
            lines.append("Status: NOT FOUND in database")
            lines.append("Message: " + cve_data.get("message", "No details available"))
            return "\n".join(lines)

        lines.append("Status: FOUND")
        lines.append("CVSS Score: " + str(cve_data.get("cvss_score", "?")))
        lines.append("Severity: " + str(cve_data.get("severity", "?")))
        lines.append("Product: " + str(cve_data.get("affected_product", "?")))
        lines.append("Vendor: " + str(cve_data.get("vendor", "?")))
        lines.append("Published: " + str(cve_data.get("published_date", "?")))
        lines.append("CWE: " + str(cve_data.get("cwe_id", "?")))
        lines.append("")
        lines.append("Description:")
        lines.append("  " + str(cve_data.get("description", "N/A")))

        refs = cve_data.get("references", [])
        if refs:
            lines.append("")
            lines.append("References:")
            for ref in refs[:5]:
                lines.append("  - " + str(ref))

        if related:
            lines.append("")
            lines.append("Related CVEs (" + str(len(related)) + "):")
            lines.append("-" * 40)
            for r in related[:5]:
                r_id = r.get("cve_id", "?")
                r_cvss = str(r.get("cvss_score", "?"))
                r_sev = r.get("severity", "?")
                lines.append("  " + r_id + " (CVSS " + r_cvss + ", " + r_sev + ")")

        return "\n".join(lines)

    # =====================================================================
    #  Output Helpers
    # =====================================================================

    def _print_status(self, message: str) -> None:
        """Print a coloured status message to the terminal.

        Parameters
        ----------
        message : str
            The message to print.
        """
        print(self.COLOR + "[RECON] " + message + self.RESET)


# =========================================================================
#  Self-Test
# =========================================================================

def _separator(title: str) -> None:
    """Print a wide section separator with a title."""
    width = 72
    cyan = "\033[96m"
    bold = "\033[1m"
    reset = "\033[0m"
    print()
    print(cyan + bold + "=" * width + reset)
    print(cyan + bold + "  " + title + reset)
    print(cyan + bold + "=" * width + reset)
    print()


def _subsection(title: str) -> None:
    """Print a subsection header."""
    cyan = "\033[96m"
    reset = "\033[0m"
    print(cyan + "-" * 60 + reset)
    print(cyan + "  " + title + reset)
    print(cyan + "-" * 60 + reset)


def _print_pass(test_name: str) -> None:
    """Print a PASS indicator."""
    green = "\033[92m"
    reset = "\033[0m"
    print(green + "  [PASS] " + test_name + reset)


def _print_fail(test_name: str, reason: str) -> None:
    """Print a FAIL indicator."""
    red = "\033[91m"
    reset = "\033[0m"
    print(red + "  [FAIL] " + test_name + ": " + reason + reset)


def _run_self_test() -> None:
    """Run a comprehensive self-test of the RECON A2A agent.

    Creates the agent, connects MCP servers, and exercises all four skill
    routes via in-process A2A task submission.  Output is colourful with
    clear section headers and test numbering.
    """
    _separator("SecureMesh RECON Agent -- Self-Test")

    tests_passed = 0
    tests_failed = 0
    total_tests = 5

    # ------------------------------------------------------------------
    # Agent Setup
    # ------------------------------------------------------------------
    print("[Setup] Creating RECON agent ...")
    recon_agent = ReconAgent(feed=None)
    print("[Setup] Connecting MCP servers ...")
    recon_agent.setup_mcp()
    print()

    # Create an A2A client that talks directly to the agent
    client = A2AClient(agent_instance=recon_agent)

    # ------------------------------------------------------------------
    # Test 1: Network Scan of 10.0.1.0/24
    # ------------------------------------------------------------------
    _subsection("Test 1: Network Scan of 10.0.1.0/24")
    try:
        msg = Message.text("user", "Scan 10.0.1.0/24 for open ports and vulnerabilities")
        result_task = client.send_task(msg)

        assert result_task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED but got " + result_task.status.state
        )
        assert len(result_task.artifacts) >= 2, (
            "Expected at least 2 artifacts but got " + str(len(result_task.artifacts))
        )

        # Print scan summary
        for artifact in result_task.artifacts:
            if artifact.name == "network-scan-summary":
                summary_text = artifact.get_text()
                print()
                for line in summary_text.split("\n")[:20]:
                    print("    " + line)
                if summary_text.count("\n") > 20:
                    remaining = summary_text.count("\n") - 20
                    print("    ... (" + str(remaining) + " more lines)")
                break

        # Print data artifact highlights
        for artifact in result_task.artifacts:
            if artifact.name == "network-scan-results":
                data = artifact.get_data()
                if data:
                    print()
                    print("    Data artifact keys: " + ", ".join(data.keys()))
                    print("    Hosts discovered: " + str(data.get("hosts_discovered", "?")))
                    print("    Total open ports: " + str(data.get("total_open_ports", "?")))
                    print("    Total vulns: " + str(data.get("total_vulnerabilities", "?")))
                break

        _print_pass("Network scan completed with " + str(len(result_task.artifacts)) + " artifacts")
        tests_passed += 1
    except Exception as exc:
        _print_fail("Network scan", str(exc))
        tests_failed += 1
    print()

    # ------------------------------------------------------------------
    # Test 2: Vulnerability Discovery on 10.0.1.5
    # ------------------------------------------------------------------
    _subsection("Test 2: Vulnerability Discovery on 10.0.1.5")
    try:
        msg = Message.text(
            "user",
            "Find vulnerabilities and security issues on host 10.0.1.5"
        )
        result_task = client.send_task(msg)

        assert result_task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED but got " + result_task.status.state
        )
        assert len(result_task.artifacts) >= 2, (
            "Expected at least 2 artifacts but got " + str(len(result_task.artifacts))
        )

        # Print vulnerability summary
        for artifact in result_task.artifacts:
            if artifact.name == "vulnerability-summary":
                summary_text = artifact.get_text()
                print()
                for line in summary_text.split("\n")[:18]:
                    print("    " + line)
                break

        # Print data highlights
        for artifact in result_task.artifacts:
            if artifact.name == "vulnerability-report":
                data = artifact.get_data()
                if data:
                    print()
                    print("    Total vulns: " + str(data.get("total_vulnerabilities", "?")))
                    print("    Risk score: " + str(data.get("risk_score", "?")))
                    print("    Risk grade: " + str(data.get("risk_grade", "?")))
                    detailed = data.get("detailed_cves", [])
                    print("    Detailed CVEs: " + str(len(detailed)))
                    for cve in detailed[:3]:
                        cve_id = cve.get("cve_id", "?")
                        cvss = str(cve.get("cvss_score", "?"))
                        print("      " + cve_id + " (CVSS " + cvss + ")")
                break

        _print_pass("Vulnerability discovery completed with " + str(len(result_task.artifacts)) + " artifacts")
        tests_passed += 1
    except Exception as exc:
        _print_fail("Vulnerability discovery", str(exc))
        tests_failed += 1
    print()

    # ------------------------------------------------------------------
    # Test 3: Attack Surface Analysis
    # ------------------------------------------------------------------
    _subsection("Test 3: Attack Surface Analysis")
    try:
        msg = Message.text(
            "user",
            "Generate a full attack surface report with topology mapping"
        )
        result_task = client.send_task(msg)

        assert result_task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED but got " + result_task.status.state
        )
        assert len(result_task.artifacts) >= 2, (
            "Expected at least 2 artifacts but got " + str(len(result_task.artifacts))
        )

        # Print attack surface summary
        for artifact in result_task.artifacts:
            if artifact.name == "attack-surface-summary":
                summary_text = artifact.get_text()
                print()
                for line in summary_text.split("\n")[:22]:
                    print("    " + line)
                if summary_text.count("\n") > 22:
                    remaining = summary_text.count("\n") - 22
                    print("    ... (" + str(remaining) + " more lines)")
                break

        # Print topology map excerpt if present
        for artifact in result_task.artifacts:
            if artifact.name == "topology-map":
                topo_text = artifact.get_text()
                if topo_text:
                    print()
                    print("    Topology Map (excerpt):")
                    topo_lines = topo_text.split("\n")
                    for line in topo_lines[:15]:
                        print("    " + line)
                    if len(topo_lines) > 15:
                        remaining = len(topo_lines) - 15
                        print("    ... (" + str(remaining) + " more lines)")
                break

        # Data highlights
        for artifact in result_task.artifacts:
            if artifact.name == "attack-surface-report":
                data = artifact.get_data()
                if data:
                    print()
                    print("    Total assets: " + str(data.get("total_assets", "?")))
                    print("    Attack surface score: " + str(data.get("attack_surface_score", "?")))
                    print("    Total vulns: " + str(data.get("total_vulnerabilities", "?")))
                    zones = data.get("topology_zones", [])
                    print("    Topology zones: " + str(len(zones)))
                    for z in zones:
                        name = z.get("name", "?")
                        count = z.get("asset_count", 0)
                        print("      " + name + ": " + str(count) + " assets")
                break

        artifact_count = len(result_task.artifacts)
        _print_pass("Attack surface analysis completed with " + str(artifact_count) + " artifacts")
        tests_passed += 1
    except Exception as exc:
        _print_fail("Attack surface analysis", str(exc))
        tests_failed += 1
    print()

    # ------------------------------------------------------------------
    # Test 4: CVE Lookup
    # ------------------------------------------------------------------
    _subsection("Test 4: CVE Lookup -- CVE-2024-3400")
    try:
        msg = Message.text("user", "Look up details for CVE-2024-3400")
        result_task = client.send_task(msg)

        assert result_task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED but got " + result_task.status.state
        )
        assert len(result_task.artifacts) >= 2, (
            "Expected at least 2 artifacts but got " + str(len(result_task.artifacts))
        )

        # Print CVE summary
        for artifact in result_task.artifacts:
            if artifact.name == "cve-summary":
                summary_text = artifact.get_text()
                print()
                for line in summary_text.split("\n")[:20]:
                    print("    " + line)
                break

        # Data highlights
        for artifact in result_task.artifacts:
            if artifact.name == "cve-details":
                data = artifact.get_data()
                if data:
                    details = data.get("details", {})
                    print()
                    print("    Found: " + str(details.get("found", False)))
                    print("    CVSS: " + str(details.get("cvss_score", "?")))
                    print("    Severity: " + str(details.get("severity", "?")))
                    print("    Product: " + str(details.get("affected_product", "?")))
                    related = data.get("related_cves", [])
                    print("    Related CVEs: " + str(len(related)))
                break

        _print_pass("CVE lookup completed with " + str(len(result_task.artifacts)) + " artifacts")
        tests_passed += 1
    except Exception as exc:
        _print_fail("CVE lookup", str(exc))
        tests_failed += 1
    print()

    # ------------------------------------------------------------------
    # Test 5: Agent Card Verification
    # ------------------------------------------------------------------
    _subsection("Test 5: Agent Card Verification")
    try:
        card = recon_agent.get_agent_card()

        assert card.name == "RECON", (
            "Expected name 'RECON' but got '" + card.name + "'"
        )
        assert card.version == "1.0.0", (
            "Expected version '1.0.0' but got '" + card.version + "'"
        )
        assert len(card.skills) == 3, (
            "Expected 3 skills but got " + str(len(card.skills))
        )

        print("    Agent Card:")
        print("      Name: " + card.name)
        print("      Description: " + card.description)
        print("      Version: " + card.version)
        print("      URL: " + card.url)
        print("      Skills: " + str(len(card.skills)))
        for skill in card.skills:
            print("        - " + skill.id + ": " + skill.name)
            print("          Tags: " + ", ".join(skill.tags))
            print("          Examples: " + str(skill.examples))
        print("      Capabilities:")
        print("        Streaming: " + str(card.capabilities.streaming))
        print("        Push Notifications: " + str(card.capabilities.push_notifications))
        print("        State History: " + str(card.capabilities.state_transition_history))
        print("      Input Modes: " + str(card.default_input_modes))
        print("      Output Modes: " + str(card.default_output_modes))
        print("      Provider: " + str(card.provider))

        # Verify skill IDs
        skill_ids = [s.id for s in card.skills]
        assert "network-scan" in skill_ids, "Missing skill 'network-scan'"
        assert "vuln-discovery" in skill_ids, "Missing skill 'vuln-discovery'"
        assert "attack-surface" in skill_ids, "Missing skill 'attack-surface'"

        # Verify capabilities
        assert card.capabilities.state_transition_history is True, (
            "state_transition_history should be True"
        )

        # Verify A2A client can retrieve the card
        a2a_card = client.get_agent_card()
        assert a2a_card.name == "RECON", "A2A client card name mismatch"
        print()
        print("    A2A client card retrieval: OK")

        _print_pass("Agent card verified: 3 skills, all capabilities correct")
        tests_passed += 1
    except Exception as exc:
        _print_fail("Agent card verification", str(exc))
        tests_failed += 1
    print()

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    _separator("Self-Test Summary")

    green = "\033[92m"
    red = "\033[91m"
    bold = "\033[1m"
    reset = "\033[0m"

    print("  Agent:          RECON v1.0.0")
    print("  Skills:         3 (network-scan, vuln-discovery, attack-surface)")
    print("  MCP Servers:    2 (mcp_vuln_scanner, mcp_asset_inventory)")
    print("  Tests executed: " + str(total_tests))
    print("  Tests passed:   " + green + str(tests_passed) + reset)
    if tests_failed > 0:
        print("  Tests failed:   " + red + str(tests_failed) + reset)
    else:
        print("  Tests failed:   0")
    print()

    if tests_failed == 0:
        print(
            bold + green
            + "  Status: ALL " + str(tests_passed)
            + " TESTS PASSED"
            + reset
        )
    else:
        print(
            bold + red
            + "  Status: " + str(tests_failed) + " TEST(S) FAILED"
            + reset
        )

    print()
    print("=" * 72)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    _run_self_test()
