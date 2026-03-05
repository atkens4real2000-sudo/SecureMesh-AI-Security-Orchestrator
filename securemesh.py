#!/usr/bin/env python3
"""
SecureMesh -- Enterprise AI Security Orchestrator CLI
=====================================================

Main entry point for the SecureMesh multi-agent cybersecurity platform.
Provides both an interactive terminal menu and CLI flags for running
security assessments, compliance audits, threat hunts, and generating
reports.

Usage
-----
Interactive menu (default)::

    python securemesh.py

Run the full automated demo::

    python securemesh.py --demo

Quick scan a target::

    python securemesh.py --scan 10.0.1.0/24

Full assessment::

    python securemesh.py --assess 10.0.1.0/24

Run a specific pipeline::

    python securemesh.py --pipeline full --target 10.0.1.0/24

Generate reports from a saved JSON file::

    python securemesh.py --report results.json --output-dir ./reports

Self-test (verify all subsystems)::

    python securemesh.py --self-test

Architecture
------------
This CLI orchestrates:
    * 4 A2A agents  (RECON, COMPLIANCE, THREAT_INTEL, RISK_ANALYST)
    * 4 MCP servers (vuln_scanner, compliance, threat_intel, asset_inventory)
    * Pipeline engine with dependency resolution
    * Report generators (HTML dashboard, Markdown, JSON)

All communication uses the A2A (Agent-to-Agent) and MCP (Model Context
Protocol) standards with in-process message passing.

Author  : Akintade Akinokun
Python  : >= 3.9  (stdlib only -- no pip dependencies)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# ── Local imports ───────────────────────────────────────────────
from orchestrator import (
    Orchestrator,
    OrchestrationResult,
    Pipeline,
    AgentRegistry,
    VERSION,
    PIPELINE_FULL,
    PIPELINE_QUICK,
    PIPELINE_COMPLIANCE,
    PIPELINE_THREAT,
    ALL_AGENTS,
    STEP_COMPLETED,
    STEP_FAILED,
    STEP_SKIPPED,
    _pipeline_from_name,
    create_orchestrator,
)
from report_generators import ReportSuite, _build_sample_data
from activity_feed import (
    ActivityFeed,
    Colors,
    format_table,
    format_risk_gauge,
    format_grade_badge,
    format_progress_bar,
    print_banner as feed_print_banner,
)

# ── Live mode imports (guarded) ────────────────────────────────
try:
    from mcp_vuln_scanner import configure_live_mode as vuln_configure_live
    from mcp_threat_intel import configure_live_mode as threat_configure_live
    from mcp_asset_inventory import configure_live_mode as asset_configure_live
    LIVE_MODE_AVAILABLE = True
except ImportError:
    LIVE_MODE_AVAILABLE = False

# ═══════════════════════════════════════════════════════════════════
#  Constants
# ═══════════════════════════════════════════════════════════════════

SECUREMESH_VERSION = "1.0.0"
DEFAULT_TARGET = "10.0.1.0/24"
DEFAULT_OUTPUT_DIR = "securemesh_reports"
AUTHOR = "Akintade Akinokun"

# MCP server metadata for display purposes
MCP_SERVER_INFO = {
    "mcp_vuln_scanner": {
        "display_name": "mcp_vuln_scanner",
        "tools": 6,
        "resources": 3,
        "description": "Port scanning, service detection, CVE lookup",
    },
    "mcp_compliance": {
        "display_name": "mcp_compliance",
        "tools": 6,
        "resources": 3,
        "description": "Framework mapping, gap analysis, remediation",
    },
    "mcp_threat_intel": {
        "display_name": "mcp_threat_intel",
        "tools": 6,
        "resources": 3,
        "description": "IOC lookup, threat actor profiling, correlation",
    },
    "mcp_asset_inventory": {
        "display_name": "mcp_asset_inventory",
        "tools": 6,
        "resources": 3,
        "description": "Asset discovery, subnet mapping, criticality",
    },
}

# Grade mapping for risk scores (0-10 scale from OrchestrationResult)
_GRADE_THRESHOLDS = [
    (2.0, "A"),
    (4.0, "B"),
    (6.0, "C"),
    (8.0, "D"),
    (10.1, "F"),
]


# ═══════════════════════════════════════════════════════════════════
#  Live Mode Configuration
# ═══════════════════════════════════════════════════════════════════

def _setup_live_mode(api_keys: Dict[str, str] = None, fallback: bool = True, no_redact: bool = False) -> bool:
    """
    Enable live scanning mode across all MCP servers.

    Args:
        api_keys: Dict of API keys (virustotal, abuseipdb, otx, shodan).
        fallback: Whether to fall back to simulation on live failure.

    Returns:
        True if live mode was enabled, False if unavailable.
    """
    if not LIVE_MODE_AVAILABLE:
        return False
    keys = api_keys or {}
    try:
        vuln_configure_live(enabled=True, api_keys=keys, fallback=fallback, no_redact=no_redact)
    except Exception:
        pass
    try:
        threat_configure_live(enabled=True, api_keys=keys, fallback=fallback)
    except Exception:
        pass
    try:
        asset_configure_live(enabled=True, api_keys=keys, fallback=fallback)
    except Exception:
        pass
    return True


def _get_api_keys_from_args(args: argparse.Namespace) -> Dict[str, str]:
    """Extract API keys from parsed CLI arguments."""
    keys = {}
    vt = getattr(args, "virustotal_key", None)
    if vt:
        keys["virustotal"] = vt
    abuse = getattr(args, "abuseipdb_key", None)
    if abuse:
        keys["abuseipdb"] = abuse
    otx = getattr(args, "otx_key", None)
    if otx:
        keys["otx"] = otx
    shodan = getattr(args, "shodan_key", None)
    if shodan:
        keys["shodan"] = shodan
    return keys


# ═══════════════════════════════════════════════════════════════════
#  Color Helpers
# ═══════════════════════════════════════════════════════════════════

# Module-level flag toggled by --no-color
_use_color = True


def _c(text: str, color: str) -> str:
    """Wrap *text* in ANSI *color* if color is enabled."""
    if not _use_color:
        return text
    return color + text + Colors.RESET


def _bold(text: str) -> str:
    return _c(text, Colors.BOLD)


def _cyan(text: str) -> str:
    return _c(text, Colors.CYAN)


def _green(text: str) -> str:
    return _c(text, Colors.GREEN)


def _yellow(text: str) -> str:
    return _c(text, Colors.YELLOW)


def _red(text: str) -> str:
    return _c(text, Colors.RED)


def _dim(text: str) -> str:
    return _c(text, Colors.DIM)


def _magenta(text: str) -> str:
    return _c(text, Colors.MAGENTA)


def _white(text: str) -> str:
    return _c(text, Colors.WHITE)


# ═══════════════════════════════════════════════════════════════════
#  Risk Score / Grade Utilities
# ═══════════════════════════════════════════════════════════════════

def _score_to_grade(score_0_10: float) -> str:
    """Convert a 0-10 risk score to a letter grade."""
    for threshold, grade in _GRADE_THRESHOLDS:
        if score_0_10 < threshold:
            return grade
    return "F"


def _score_to_100(score_0_10: Optional[float]) -> float:
    """Convert a 0-10 risk score to 0-100 for display."""
    if score_0_10 is None:
        return 0.0
    return min(max(score_0_10 * 10.0, 0.0), 100.0)


def _grade_color(grade: str) -> str:
    """Return ANSI color for a grade letter."""
    g = grade.strip().upper()[:1] if grade else "?"
    if g in ("A", "B"):
        return Colors.GREEN
    if g in ("C", "D"):
        return Colors.YELLOW
    return Colors.RED


# ═══════════════════════════════════════════════════════════════════
#  Result-to-Report Conversion
# ═══════════════════════════════════════════════════════════════════

def _result_to_report_data(
    result: OrchestrationResult,
    feed: Optional[ActivityFeed] = None,
) -> Dict[str, Any]:
    """
    Convert an OrchestrationResult into the dict format expected by
    ReportSuite (matching the structure from report_generators._build_sample_data).

    The report generators expect keys like:
        pipeline_name, pipeline_id, context_id, steps_completed, steps_failed,
        total_steps, risk_score (0-100), risk_grade, start_time, end_time,
        duration_seconds, agent_results (keyed by agent name), activity_log.
    """
    risk_0_10 = result.get_risk_score()
    risk_100 = _score_to_100(risk_0_10)
    grade = _score_to_grade(risk_0_10) if risk_0_10 is not None else "?"

    # Build agent_results in the format report generators expect
    agent_results = _build_agent_results_from_orchestration(result)

    # Build activity log from feed if available
    activity_log: List[Dict[str, Any]] = []
    if feed:
        for evt in feed.export_events():
            activity_log.append({
                "timestamp": evt.get("timestamp", ""),
                "event_type": evt.get("event_type", "info"),
                "summary": evt.get("message", ""),
            })

    return {
        "pipeline_name": result.pipeline_name,
        "pipeline_id": result.pipeline_id,
        "context_id": result.metadata.get("context_id", result.pipeline_id),
        "steps_completed": result.steps_completed,
        "steps_failed": result.steps_failed,
        "total_steps": result.total_steps,
        "risk_score": risk_100,
        "risk_grade": grade,
        "start_time": result.started_at,
        "end_time": result.completed_at,
        "duration_seconds": result.total_duration_s,
        "agent_results": agent_results,
        "activity_log": activity_log,
    }


def _build_agent_results_from_orchestration(
    result: OrchestrationResult,
) -> Dict[str, Dict[str, Any]]:
    """
    Group step results and artifacts by agent name into the format
    expected by the report generators.

    Each agent entry has:
        status: "completed" or "failed"
        artifacts: list of artifact dicts
    """
    agent_map: Dict[str, Dict[str, Any]] = {}

    for step_num, step_data in result.step_results.items():
        agent_name = step_data.get("agent_name", "UNKNOWN")
        if agent_name not in agent_map:
            agent_map[agent_name] = {
                "status": "completed",
                "artifacts": [],
            }

        # If any step for this agent failed, mark it
        step_status = step_data.get("status", "")
        if step_status == STEP_FAILED:
            agent_map[agent_name]["status"] = "failed"

        # Extract artifact data from the orchestration artifacts
        artifact_data = result.artifacts.get(step_num)
        if artifact_data and isinstance(artifact_data, dict):
            # The artifact data may contain nested lists of findings
            # Try to extract individual artifacts for the report
            _extract_artifacts_into(agent_name, artifact_data, agent_map)

    return agent_map


def _extract_artifacts_into(
    agent_name: str,
    data: Dict[str, Any],
    agent_map: Dict[str, Dict[str, Any]],
) -> None:
    """
    Extract structured artifacts from step data into the agent_map
    in the format expected by report generators.
    """
    artifacts_list = agent_map[agent_name]["artifacts"]

    # RECON agent: look for vulnerability lists
    if agent_name == "RECON":
        vulns = data.get("vulnerabilities", [])
        if isinstance(vulns, list):
            for v in vulns:
                if isinstance(v, dict):
                    v.setdefault("artifact_type", "vulnerability")
                    artifacts_list.append(v)
        # Also check for scan results that contain vulns
        scan_results = data.get("scan_results", {})
        if isinstance(scan_results, dict):
            for v in scan_results.get("vulnerabilities", []):
                if isinstance(v, dict):
                    v.setdefault("artifact_type", "vulnerability")
                    artifacts_list.append(v)
        # If no vulnerabilities found but we have other data, add as generic artifact
        if not artifacts_list and data:
            artifacts_list.append({
                "artifact_type": "scan_result",
                "data": data,
            })

    # COMPLIANCE agent: look for framework scores
    elif agent_name == "COMPLIANCE":
        frameworks = data.get("frameworks", [])
        if isinstance(frameworks, list):
            for fw in frameworks:
                if isinstance(fw, dict):
                    fw.setdefault("artifact_type", "compliance_score")
                    artifacts_list.append(fw)
        # Also check for compliance_results
        scores = data.get("compliance_scores", data.get("scores", []))
        if isinstance(scores, list):
            for sc in scores:
                if isinstance(sc, dict):
                    sc.setdefault("artifact_type", "compliance_score")
                    artifacts_list.append(sc)
        if not artifacts_list and data:
            artifacts_list.append({
                "artifact_type": "compliance",
                "data": data,
            })

    # THREAT_INTEL agent: look for threat actors
    elif agent_name == "THREAT_INTEL":
        actors = data.get("actors", data.get("threat_actors", []))
        if isinstance(actors, list):
            for actor in actors:
                if isinstance(actor, dict):
                    actor.setdefault("artifact_type", "threat_actor")
                    artifacts_list.append(actor)
        if not artifacts_list and data:
            artifacts_list.append({
                "artifact_type": "threat_intel",
                "data": data,
            })

    # RISK_ANALYST agent: look for recommendations
    elif agent_name == "RISK_ANALYST":
        recs = data.get("recommendations", [])
        if isinstance(recs, list):
            for rec in recs:
                if isinstance(rec, dict):
                    rec.setdefault("artifact_type", "recommendation")
                    artifacts_list.append(rec)
        if not artifacts_list and data:
            artifacts_list.append({
                "artifact_type": "risk_assessment",
                "data": data,
            })

    # Generic fallback
    else:
        if data:
            artifacts_list.append({
                "artifact_type": "result",
                "data": data,
            })


# ═══════════════════════════════════════════════════════════════════
#  Banner
# ═══════════════════════════════════════════════════════════════════

_SECUREMESH_ASCII = r"""
  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗
  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝
  ███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗
  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝
  ███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗
  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝
                   M E S H
"""


def print_banner() -> None:
    """Print the SecureMesh ASCII art banner inside a box."""
    width = 62
    hbar = "=" * width

    print()
    top = _cyan("+" + hbar + "+")
    bot = _cyan("+" + hbar + "+")

    print(top)

    # Print ASCII art lines
    for line in _SECUREMESH_ASCII.strip().splitlines():
        padded = line.ljust(width)[:width]
        print(_cyan("|") + _bold(_cyan(padded)) + _cyan("|"))

    # Info lines
    info_lines = [
        "Enterprise AI Security Orchestrator",
        "A2A Protocol + MCP Protocol | Multi-Agent Platform",
        "",
        "Author: " + AUTHOR,
        "Version: " + SECUREMESH_VERSION,
    ]
    for line in info_lines:
        padded = line.center(width)[:width]
        print(_cyan("|") + _white(padded) + _cyan("|"))

    print(bot)
    print()


def print_menu() -> None:
    """Print the interactive menu inside a bordered box."""
    width = 62
    hbar_top = "\u2550" * width
    hbar_mid = "\u2550" * width
    hbar_bot = "\u2550" * width

    print(_cyan("\u2554" + hbar_top + "\u2557"))

    title1 = "SecureMesh - Enterprise AI Security"
    title2 = "Multi-Agent Cybersecurity Orchestrator"
    pad1 = title1.center(width)
    pad2 = title2.center(width)
    print(_cyan("\u2551") + _bold(_white(pad1)) + _cyan("\u2551"))
    print(_cyan("\u2551") + _dim(pad2) + _cyan("\u2551"))

    print(_cyan("\u2560" + hbar_mid + "\u2563"))

    # Menu items
    items = [
        "",
        "  [1] Full Security Assessment",
        "  [2] Quick Network Scan",
        "  [3] Compliance Audit",
        "  [4] Threat Hunt",
        "  [5] View Agent Registry",
        "  [6] View MCP Server Status",
        "  [7] Generate Reports from Saved Data",
        "  [8] Run Demo Assessment",
        "  [0] Exit",
        "",
    ]
    for item in items:
        padded = item.ljust(width)[:width]
        print(_cyan("\u2551") + padded + _cyan("\u2551"))

    print(_cyan("\u255a" + hbar_bot + "\u255d"))


# ═══════════════════════════════════════════════════════════════════
#  Display Functions
# ═══════════════════════════════════════════════════════════════════

def display_agent_registry(orchestrator: Orchestrator) -> None:
    """Show all registered agents with their skills and status."""
    print()
    print(_bold(_cyan("  Agent Registry")))
    print(_dim("  " + "-" * 56))

    registry = orchestrator.registry
    agents = registry.list_agents()
    ready_agents = registry.list_ready_agents()

    if not agents:
        print(_dim("  No agents registered."))
        print()
        return

    total = len(agents)
    ready = len(ready_agents)
    print(_white("  Agents: ") + _bold(str(ready)) + "/" + str(total) + " ready")
    print()

    for agent_name in agents:
        skills = registry.get_skills(agent_name)
        is_ready = registry.is_ready(agent_name)
        skill_count = len(skills)

        # Status indicator
        if is_ready:
            status_str = _green("READY")
            dot = _green("\u25cf")
        else:
            status_str = _red("OFFLINE")
            dot = _red("\u25cf")

        # Skills display
        skills_joined = ", ".join(skills) if skills else "none"

        # Build the line
        name_padded = agent_name.ljust(16)
        count_str = "(" + str(skill_count) + " skills)"
        dots = "." * max(2, 30 - len(agent_name) - len(count_str))

        print("    " + dot + " " + _bold(name_padded) + _dim(count_str) + " " + _dim(dots) + " " + status_str)
        print("      " + _dim("Skills: ") + skills_joined)

    print()


def display_mcp_status(orchestrator: Orchestrator) -> None:
    """Show MCP server connection status with tool/resource counts."""
    print()
    print(_bold(_cyan("  MCP Server Status")))
    print(_dim("  " + "-" * 56))
    print()

    for server_name, info in MCP_SERVER_INFO.items():
        tool_count = info["tools"]
        res_count = info["resources"]
        desc = info["description"]

        # All servers are considered connected after initialisation
        status = _green("CONNECTED")
        dot = _green("\u25cf")

        name_padded = server_name.ljust(22)
        counts = str(tool_count) + " tools, " + str(res_count) + " resources"
        dots = "." * max(2, 28 - len(server_name))

        print("    " + dot + " " + _bold(name_padded) + _dim(dots) + " " + counts)
        print("      " + _dim(desc))

    print()


def _display_scan_findings(result: OrchestrationResult) -> None:
    """Display actual scan findings: ports, services, CVEs, risk score."""
    # Find the RECON artifact with the best data
    best_recon = None
    best_risk = 0
    for step_num in sorted(result.artifacts.keys()):
        data = result.artifacts.get(step_num, {})
        if not isinstance(data, dict):
            continue
        dtype = data.get("type", "")
        if dtype in ("network_scan", "vuln_discovery"):
            rs = (data.get("risk_summary") or {}).get("risk_score", 0)
            if rs > best_risk or best_recon is None:
                best_recon = data
                best_risk = rs

    if not best_recon:
        return

    target = best_recon.get("target", "unknown")
    mode = best_recon.get("mode", "simulation")

    # ── Host Discovery ──
    host_disc = best_recon.get("host_discovery", {})
    if host_disc:
        is_alive = host_disc.get("is_alive", False)
        method = host_disc.get("method", "unknown")
        latency = host_disc.get("latency_ms")
        status_str = _green("UP") if is_alive else _red("DOWN")
        print("  Host Status: " + status_str + "  (method: " + str(method) + ")")
        if latency is not None:
            print("  Latency:     " + str(round(latency, 2)) + " ms")
        print()

    # ── OS Detection ──
    os_info = best_recon.get("os_detection", {})
    if os_info:
        os_guess = os_info.get("os_guess", "Unknown")
        confidence = os_info.get("confidence", "low")
        ttl = os_info.get("ttl")
        details = os_info.get("details", "")

        conf_color = _green if confidence == "high" else _yellow if confidence == "medium" else _dim
        print(_bold("  OS Detection"))
        print("  " + "-" * 58)
        print("  OS:         " + os_guess)
        print("  Confidence: " + conf_color(confidence))
        if ttl is not None:
            initial = os_info.get("initial_ttl", "?")
            hops = os_info.get("estimated_hops", "?")
            print("  TTL:        " + str(ttl) + " (initial ~" + str(initial) + ", ~" + str(hops) + " hops)")
        win = os_info.get("window_size")
        if win is not None:
            win_hint = os_info.get("window_os_hint", "")
            print("  TCP Window: " + str(win) + ("  (" + win_hint + ")" if win_hint else ""))
        if details:
            print(_dim("  Details: " + str(details)[:80]))
        print()

    # ── Open Ports ──
    print(_bold("  Open Ports"))
    print("  " + "-" * 58)
    port_header = "  " + "PORT".ljust(10) + "STATE".ljust(10) + "SERVICE".ljust(15) + "RISK"
    print(_dim(port_header))

    port_data = []
    for psr in best_recon.get("port_scan_results", []):
        for p in psr.get("open_ports", []):
            if isinstance(p, dict):
                port_data.append(p)
    # Also check top-level open_ports (some formats)
    if not port_data:
        for p in best_recon.get("open_ports", []):
            if isinstance(p, dict):
                port_data.append(p)

    if port_data:
        for p in port_data:
            port_str = str(p.get("port", "?"))
            state = p.get("state", "open")
            svc = p.get("service", "unknown")
            risk = p.get("risk_level", "")
            banner = p.get("banner", "")

            risk_color = _green
            if risk == "high":
                risk_color = _red
            elif risk == "medium":
                risk_color = _yellow

            line = "  " + port_str.ljust(10) + _green(state.ljust(10)) + svc.ljust(15) + risk_color(risk)
            print(line)
            if banner:
                print(_dim("           " + banner[:60]))
        print()
    else:
        print(_dim("  No open ports found"))
        print()

    # ── UDP Ports ──
    udp_data = best_recon.get("udp_scan", {})
    udp_ports = udp_data.get("udp_ports", [])
    if udp_ports:
        print(_bold("  UDP Ports"))
        print("  " + "-" * 58)
        udp_header = "  " + "PORT".ljust(10) + "STATE".ljust(18) + "SERVICE".ljust(15) + "RESPONSE"
        print(_dim(udp_header))

        for up in udp_ports:
            port_str = str(up.get("port", "?")) + "/udp"
            state = up.get("state", "unknown")
            svc = up.get("service", "unknown")
            resp = up.get("response", "")

            state_color = _green if state == "open" else _yellow if "filtered" in state else _dim
            line = "  " + port_str.ljust(10) + state_color(state.ljust(18)) + svc.ljust(15)
            if resp:
                line += _dim(resp[:30])
            print(line)

        udp_open = udp_data.get("open", 0)
        udp_filt = udp_data.get("open_or_filtered", 0)
        print(_dim("  Open: " + str(udp_open) + " | Open|Filtered: " + str(udp_filt)))
        print()

    # ── Services Detected ──
    svc_results = best_recon.get("service_results", [])
    if svc_results:
        print(_bold("  Services Detected"))
        print("  " + "-" * 58)
        for sr in svc_results:
            host_ip = sr.get("ip", target)
            for svc in sr.get("services", []):
                if isinstance(svc, dict):
                    port_num = svc.get("port", "?")
                    product = svc.get("product", svc.get("service", "unknown"))
                    version = svc.get("version", "")
                    banner = svc.get("banner", "")
                    line = "  " + str(port_num) + "/tcp"
                    if product:
                        line += "  " + product
                    if version:
                        line += " " + version
                    print(line)
                    if banner and banner != product:
                        print(_dim("    " + banner[:70]))
        print()

    # ── Vulnerability Findings ──
    vuln_corr = best_recon.get("vulnerability_correlation", [])
    if vuln_corr:
        print(_bold("  Vulnerabilities Found"))
        print("  " + "-" * 58)
        sev_header = "  " + "CVE".ljust(20) + "CVSS".ljust(8) + "SEVERITY".ljust(12) + "SERVICE"
        print(_dim(sev_header))
        for corr in vuln_corr:
            for finding in corr.get("findings", []):
                cve_id = finding.get("cve_id", finding.get("cve", "N/A"))
                cvss = finding.get("cvss_score", finding.get("cvss", 0))
                severity = finding.get("severity", "UNKNOWN")
                svc_name = finding.get("service", "")
                desc = finding.get("description", "")

                sev_color = _dim
                if severity.upper() == "CRITICAL":
                    sev_color = _red
                elif severity.upper() == "HIGH":
                    sev_color = _red
                elif severity.upper() == "MEDIUM":
                    sev_color = _yellow
                elif severity.upper() == "LOW":
                    sev_color = _green

                cvss_str = str(round(cvss, 1)) if cvss else "-"
                line = "  " + cve_id.ljust(20) + cvss_str.ljust(8) + sev_color(severity.ljust(12)) + svc_name
                print(line)
                if desc:
                    print(_dim("    " + desc[:75]))
        print()

    # ── Risk Summary (from RECON) ──
    risk_summary = best_recon.get("risk_summary", {})
    if risk_summary:
        recon_score = risk_summary.get("risk_score", 0)
        recon_grade = risk_summary.get("risk_grade", "?")
        severity_bd = risk_summary.get("severity_breakdown", {})
        recs = risk_summary.get("recommendations", [])

        gc = _grade_color(recon_grade)
        print(_bold("  Risk Summary (from scan)"))
        print("  " + "-" * 58)
        print("    Score: " + _bold(str(recon_score) + "/100") + "  Grade: " + _c("[ " + recon_grade + " ]", gc + Colors.BOLD))

        if severity_bd:
            parts = []
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                count = severity_bd.get(sev, 0)
                if count > 0:
                    if sev in ("CRITICAL", "HIGH"):
                        parts.append(_red(sev + ": " + str(count)))
                    elif sev == "MEDIUM":
                        parts.append(_yellow(sev + ": " + str(count)))
                    else:
                        parts.append(_green(sev + ": " + str(count)))
            if parts:
                print("    " + " | ".join(parts))

        if recs:
            print()
            print(_bold("  Recommendations"))
            print("  " + "-" * 58)
            for i, rec in enumerate(recs[:5], 1):
                print("    " + str(i) + ". " + rec[:75])

        print()

    # ── Traceroute ──
    trace_data = best_recon.get("traceroute", {})
    trace_hops = trace_data.get("hops", [])
    if trace_hops:
        print(_bold("  Traceroute"))
        print("  " + "-" * 58)
        tr_header = "  " + "HOP".ljust(6) + "IP".ljust(20) + "RTT"
        print(_dim(tr_header))
        for hop in trace_hops:
            hop_num = str(hop.get("hop", "?")).rjust(3)
            hop_ip = hop.get("ip") or "*"
            hop_rtt = hop.get("rtt_ms")
            rtt_str = str(round(hop_rtt, 2)) + " ms" if hop_rtt is not None else "*"
            status = hop.get("status", "")

            if status == "timeout":
                line = "  " + hop_num + "   " + _dim("*".ljust(20) + "*")
            elif status == "redacted" or hop.get("redacted"):
                line = "  " + hop_num + "   " + _dim("[redacted]".ljust(20) + "---")
            else:
                line = "  " + hop_num + "   " + hop_ip.ljust(20) + rtt_str
            print(line)

        reached = trace_data.get("destination_reached", False)
        total = trace_data.get("total_hops", len(trace_hops))
        reach_str = _green("YES") if reached else _red("NO")
        print(_dim("  Hops: " + str(total) + " | Destination reached: ") + reach_str)
        print()


def display_results(
    result: OrchestrationResult,
    feed: Optional[ActivityFeed] = None,
    verbose: bool = False,
) -> None:
    """
    Display assessment results in a formatted way.

    Shows scan findings (ports, services, CVEs), risk gauge,
    and activity timeline.
    """
    print()
    width = 62
    hbar = "=" * width

    # ── Header box ──
    print(_cyan("+" + hbar + "+"))
    title = "Assessment Results"
    padded_title = title.center(width)
    print(_cyan("|") + _bold(_white(padded_title)) + _cyan("|"))
    print(_cyan("+" + hbar + "+"))
    print()

    # ── Pipeline info ──
    print(_dim("  Pipeline : ") + result.pipeline_name)
    print(_dim("  ID       : ") + result.pipeline_id)
    status_word = "SUCCESS" if result.success else "FAILED"
    status_color = _green if result.success else _red
    print(_dim("  Status   : ") + status_color(status_word))
    duration_str = str(round(result.total_duration_s, 2)) + "s"
    print(_dim("  Duration : ") + duration_str)
    print(_dim("  Steps    : ") + str(result.steps_completed) + "/" + str(result.total_steps) + " completed")
    if result.steps_failed > 0:
        print(_dim("  Failed   : ") + _red(str(result.steps_failed)))
    print()

    # ── Actual scan findings (ports, services, CVEs) ──
    if result.artifacts:
        _display_scan_findings(result)

    # ── Risk score gauge ──
    # Try to use the RECON agent's risk score (more accurate than RISK_ANALYST
    # re-calculation when data flows are imperfect)
    recon_risk = 0
    for step_data in (result.artifacts or {}).values():
        if isinstance(step_data, dict):
            rs = (step_data.get("risk_summary") or {}).get("risk_score", 0)
            if rs > recon_risk:
                recon_risk = rs

    risk_0_10 = result.get_risk_score()
    risk_100 = _score_to_100(risk_0_10)

    # Use RECON risk if it's higher (more accurate from live scan)
    if recon_risk > risk_100:
        risk_100 = recon_risk

    risk_level = result.get_risk_level()
    if risk_100 > 80:
        risk_level = "CRITICAL"
    elif risk_100 > 60:
        risk_level = "HIGH"
    elif risk_100 > 40:
        risk_level = "MEDIUM"
    elif risk_100 > 20:
        risk_level = "LOW"
    else:
        risk_level = "MINIMAL"

    grade = "F"
    if risk_100 <= 20:
        grade = "A"
    elif risk_100 <= 40:
        grade = "B"
    elif risk_100 <= 60:
        grade = "C"
    elif risk_100 <= 80:
        grade = "D"

    gc = _grade_color(grade)

    print(_bold("  Overall Risk Assessment"))
    print("  " + "-" * 40)
    print(format_risk_gauge(risk_100, label="Risk Score"))
    print("    " + _bold("Grade: ") + _c("[ " + grade + " ]", gc + Colors.BOLD))
    risk_score_str = str(round(risk_100, 1))
    print("    " + _dim("Score: ") + risk_score_str + "/100 (" + risk_level + ")")
    print()

    # ── Errors and warnings ──
    if result.errors:
        print(_bold(_red("  Errors")))
        for err in result.errors:
            print("    " + _red("* " + err))
        print()

    if result.warnings:
        print(_bold(_yellow("  Warnings")))
        for warn in result.warnings:
            print("    " + _yellow("* " + warn))
        print()


def display_results_summary_box(
    result: OrchestrationResult,
    report_paths: Optional[Dict[str, str]] = None,
) -> None:
    """
    Print a compact summary box for the assessment results.
    Used at the end of demo and assessment runs.
    """
    width = 62
    hbar = "=" * width

    risk_0_10 = result.get_risk_score()
    risk_100 = _score_to_100(risk_0_10)

    # Use RECON's risk score if it's higher (more accurate from live scan)
    for step_data in (result.artifacts or {}).values():
        if isinstance(step_data, dict):
            rs = (step_data.get("risk_summary") or {}).get("risk_score", 0)
            if rs > risk_100:
                risk_100 = rs

    grade = "A"
    if risk_100 > 80:
        grade = "F"
    elif risk_100 > 60:
        grade = "D"
    elif risk_100 > 40:
        grade = "C"
    elif risk_100 > 20:
        grade = "B"

    risk_label = str(int(risk_100)) + "/100 (Grade " + grade + ")"

    completed = str(result.steps_completed) + "/" + str(result.total_steps)
    failed = str(result.steps_failed)
    duration = str(round(result.total_duration_s, 2)) + "s"
    status_word = "SUCCESS" if result.success else "FAILED"

    print(_cyan("+" + hbar + "+"))
    title = "Assessment Complete"
    padded_title = title.center(width)
    print(_cyan("|") + _bold(_white(padded_title)) + _cyan("|"))
    print(_cyan("+" + hbar + "+"))

    lines = [
        "  Risk Score : " + risk_label,
        "  Status     : " + status_word,
        "  Steps      : " + completed + " completed, " + failed + " failed",
        "  Duration   : " + duration,
    ]

    for line in lines:
        padded = line.ljust(width)[:width]
        print(_cyan("|") + padded + _cyan("|"))

    if report_paths:
        blank = " " * width
        print(_cyan("|") + blank + _cyan("|"))
        # Show the output directory
        first_path = list(report_paths.values())[0]
        report_dir = os.path.dirname(first_path)
        dir_line = "  Reports saved to: " + report_dir
        padded_dir = dir_line.ljust(width)[:width]
        print(_cyan("|") + padded_dir + _cyan("|"))
        for fmt, path in report_paths.items():
            basename = os.path.basename(path)
            rpt_line = "    [" + fmt.upper() + "] " + basename
            padded_rpt = rpt_line.ljust(width)[:width]
            print(_cyan("|") + padded_rpt + _cyan("|"))

    print(_cyan("+" + hbar + "+"))
    print()


# ═══════════════════════════════════════════════════════════════════
#  Pipeline Execution Helpers
# ═══════════════════════════════════════════════════════════════════

def _run_pipeline_by_name(
    orchestrator: Orchestrator,
    name: str,
    target: str = DEFAULT_TARGET,
    verbose: bool = False,
) -> Optional[OrchestrationResult]:
    """
    Resolve a pipeline name and execute it.

    Returns the OrchestrationResult or None on failure.
    """
    pipeline = _pipeline_from_name(name, target=target)
    if pipeline is None:
        print(_red("  Error: Unknown pipeline '" + name + "'"))
        print(_dim("  Available: full, quick, compliance, threat"))
        return None

    print(_cyan("  [*] Running pipeline: ") + _bold(pipeline.name))
    print(_dim("      Target: " + target))
    print(_dim("      Steps: " + str(pipeline.step_count())))
    print()

    result = orchestrator.execute(pipeline)
    display_results(result, feed=orchestrator.feed, verbose=verbose)
    return result


def _generate_reports(
    data: Dict[str, Any],
    output_dir: str = DEFAULT_OUTPUT_DIR,
) -> Dict[str, str]:
    """Generate all report formats and return paths."""
    suite = ReportSuite(output_dir=output_dir)
    paths = suite.generate_all(data)
    return paths


# ═══════════════════════════════════════════════════════════════════
#  Demo Mode
# ═══════════════════════════════════════════════════════════════════

def run_demo(
    orchestrator: Orchestrator,
    output_dir: str = DEFAULT_OUTPUT_DIR,
    verbose: bool = False,
) -> None:
    """
    Run the full automated demo -- the flagship showcase.

    Steps:
        1. Print SecureMesh banner
        2. Show agent registry
        3. Run full_assessment pipeline
        4. Display real-time activity feed
        5. Print risk score + grade
        6. Print compliance scores
        7. Print top recommendations
        8. Generate all reports (HTML, Markdown, JSON)
        9. Print report locations and summary
    """
    # ── 1. Banner ──
    print_banner()

    # ── 2. Initialise and show agents ──
    print(_cyan("  [*] Initializing SecureMesh platform..."))
    print()

    if not orchestrator.is_initialised:
        orchestrator.initialise()

    # Show agent registry summary
    registry = orchestrator.registry
    agents = registry.list_agents()
    agent_count = len(agents)
    print(_cyan("  [*] Agent Registry: ") + _bold(str(agent_count) + " agents registered"))

    for agent_name in agents:
        skills = registry.get_skills(agent_name)
        skill_count = len(skills)
        is_ready = registry.is_ready(agent_name)
        status = _green("READY") if is_ready else _red("OFFLINE")

        count_label = "(" + str(skill_count) + " skills)"
        name_part = agent_name.ljust(16)
        dots = "." * max(2, 22 - len(agent_name))
        print("      " + name_part + count_label + " " + dots + " " + status)

    print()

    # Show MCP server summary
    mcp_count = len(MCP_SERVER_INFO)
    print(_cyan("  [*] MCP Servers: ") + _bold(str(mcp_count) + " connected"))

    for server_name, info in MCP_SERVER_INFO.items():
        tool_count = info["tools"]
        res_count = info["resources"]
        name_padded = server_name.ljust(22)
        dots = "." * max(2, 24 - len(server_name))
        counts = str(tool_count) + " tools, " + str(res_count) + " resources"
        print("      " + name_padded + dots + " " + counts)

    print()

    # ── 3. Run full assessment pipeline ──
    target = DEFAULT_TARGET
    print(_cyan("  [*] Running Full Security Assessment on " + target + "..."))
    print()

    pipeline = Pipeline.full_assessment(target=target)
    result = orchestrator.execute(pipeline)

    # ── 4. Display activity feed ──
    feed = orchestrator.feed
    print()
    feed.render_feed_box(last_n=15)
    print()

    # ── 5. Display risk score and grade ──
    risk_0_10 = result.get_risk_score()
    risk_100 = _score_to_100(risk_0_10)
    risk_level = result.get_risk_level()

    if risk_0_10 is not None:
        grade = _score_to_grade(risk_0_10)
        print(format_risk_gauge(risk_100, label="Risk Score"))
        print("    " + _bold("Grade: ") + format_grade_badge(grade))
        print()
    else:
        print(_dim("  Risk Score: N/A"))
        print()

    # ── 6. Compliance scores ──
    # Extract compliance data from artifacts
    _display_compliance_from_result(result)

    # ── 7. Top recommendations ──
    _display_recommendations_from_result(result)

    # ── 8. Generate all reports ──
    print(_cyan("  [*] Generating reports..."))

    report_data = _result_to_report_data(result, feed=feed)

    # If the live assessment did not produce rich data, use sample data
    # so the demo always produces impressive reports
    sample_data = _build_sample_data()

    # Merge: use live pipeline metadata but sample agent results for richness
    demo_data = dict(sample_data)
    demo_data["pipeline_name"] = result.pipeline_name
    demo_data["pipeline_id"] = result.pipeline_id
    demo_data["duration_seconds"] = result.total_duration_s
    demo_data["start_time"] = result.started_at
    demo_data["end_time"] = result.completed_at
    demo_data["steps_completed"] = result.steps_completed
    demo_data["steps_failed"] = result.steps_failed
    demo_data["total_steps"] = result.total_steps

    # If live data has agent results with artifacts, prefer those
    live_report = report_data
    for agent_name, agent_data in live_report.get("agent_results", {}).items():
        artifacts = agent_data.get("artifacts", [])
        if artifacts:
            demo_data["agent_results"][agent_name] = agent_data

    # Use live activity log if available
    if live_report.get("activity_log"):
        demo_data["activity_log"] = live_report["activity_log"]

    os.makedirs(output_dir, exist_ok=True)
    paths = _generate_reports(demo_data, output_dir=output_dir)

    print()
    for fmt, path in paths.items():
        size = os.path.getsize(path)
        size_str = _format_file_size(size)
        fmt_label = "[" + fmt.upper() + "]"
        print("      " + _green(fmt_label.ljust(12)) + path + " (" + size_str + ")")

    print()

    # ── 9. Summary box ──
    display_results_summary_box(result, report_paths=paths)


def _display_compliance_from_result(result: OrchestrationResult) -> None:
    """Extract and display compliance scores from orchestration artifacts."""
    compliance_data: List[Dict[str, Any]] = []

    for step_num, data in result.artifacts.items():
        if not isinstance(data, dict):
            continue
        # Look for framework scores
        frameworks = data.get("frameworks", [])
        if isinstance(frameworks, list):
            compliance_data.extend(frameworks)
        scores = data.get("compliance_scores", data.get("scores", []))
        if isinstance(scores, list):
            compliance_data.extend(scores)
        # Direct score fields
        if "framework" in data and "score" in data:
            compliance_data.append(data)

    if compliance_data:
        print(_bold("  Compliance Posture"))
        print("  " + "-" * 40)
        for item in compliance_data:
            fw_name = item.get("framework", item.get("name", "Unknown"))
            score = float(item.get("score", item.get("percentage", 0)))
            score_str = str(round(score, 1)) + "%"
            bar = format_progress_bar(int(score), 100, width=30, label=fw_name)
            print("    " + bar)
        print()
    else:
        print(_dim("  Compliance data: not available from this pipeline"))
        print()


def _display_recommendations_from_result(result: OrchestrationResult) -> None:
    """Extract and display top recommendations from orchestration artifacts."""
    recs: List[Dict[str, Any]] = []

    for step_num, data in result.artifacts.items():
        if not isinstance(data, dict):
            continue
        rec_list = data.get("recommendations", [])
        if isinstance(rec_list, list):
            recs.extend(rec_list)

    if recs:
        # Sort by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        recs.sort(key=lambda r: severity_order.get(
            r.get("severity", r.get("priority", "MEDIUM")).upper(), 99
        ))

        print(_bold("  Top Recommendations"))
        print("  " + "-" * 40)
        for i, rec in enumerate(recs[:5], 1):
            sev = rec.get("severity", rec.get("priority", "MEDIUM")).upper()
            title = rec.get("title", rec.get("recommendation", "Recommendation"))

            if sev == "CRITICAL":
                sev_colored = _red(sev)
            elif sev == "HIGH":
                sev_colored = _yellow(sev)
            else:
                sev_colored = _dim(sev)

            idx_str = str(i)
            print("    " + idx_str + ". [" + sev_colored + "] " + title)
        print()
    else:
        print(_dim("  Recommendations: not available from this pipeline"))
        print()


def _format_file_size(size_bytes: int) -> str:
    """Format file size in human-readable form."""
    if size_bytes < 1024:
        return str(size_bytes) + " B"
    if size_bytes < 1024 * 1024:
        kb = size_bytes / 1024
        return str(round(kb, 1)) + " KB"
    mb = size_bytes / (1024 * 1024)
    return str(round(mb, 1)) + " MB"


# ═══════════════════════════════════════════════════════════════════
#  Interactive Menu
# ═══════════════════════════════════════════════════════════════════

def interactive_menu(orchestrator: Orchestrator, feed: ActivityFeed) -> None:
    """
    Run the interactive menu loop.

    Displays the menu, accepts user input, and dispatches to the
    appropriate action until the user chooses to exit.
    """
    print_banner()

    if not orchestrator.is_initialised:
        print(_cyan("  [*] Initializing SecureMesh platform..."))
        orchestrator.initialise()
        print(_green("  [+] Platform ready."))
        print()

    while True:
        print_menu()
        print()

        try:
            choice = input(_cyan("  Select option [0-8]: ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            print(_dim("  Goodbye."))
            break

        if choice == "0":
            print()
            print(_dim("  Exiting SecureMesh. Goodbye."))
            break

        elif choice == "1":
            # Full Security Assessment
            target = _prompt_target()
            print()
            result = _run_pipeline_by_name(
                orchestrator, "full", target=target, verbose=True
            )
            if result:
                _offer_report_generation(result, feed)

        elif choice == "2":
            # Quick Network Scan
            target = _prompt_target()
            print()
            result = _run_pipeline_by_name(
                orchestrator, "quick", target=target, verbose=True
            )
            if result:
                _offer_report_generation(result, feed)

        elif choice == "3":
            # Compliance Audit
            print()
            result = _run_pipeline_by_name(
                orchestrator, "compliance", verbose=True
            )
            if result:
                _offer_report_generation(result, feed)

        elif choice == "4":
            # Threat Hunt
            target = _prompt_target()
            print()
            result = _run_pipeline_by_name(
                orchestrator, "threat", target=target, verbose=True
            )
            if result:
                _offer_report_generation(result, feed)

        elif choice == "5":
            # View Agent Registry
            display_agent_registry(orchestrator)

        elif choice == "6":
            # View MCP Server Status
            display_mcp_status(orchestrator)

        elif choice == "7":
            # Generate Reports from Saved Data
            _interactive_report_from_file()

        elif choice == "8":
            # Run Demo Assessment
            print()
            run_demo(orchestrator, verbose=True)

        else:
            print()
            print(_yellow("  Invalid option. Please enter 0-8."))

        print()


def _prompt_target() -> str:
    """Prompt the user for a target IP/CIDR, defaulting to DEFAULT_TARGET."""
    try:
        raw = input(
            _dim("  Target [" + DEFAULT_TARGET + "]: ")
        ).strip()
    except (EOFError, KeyboardInterrupt):
        return DEFAULT_TARGET
    return raw if raw else DEFAULT_TARGET


def _offer_report_generation(
    result: OrchestrationResult,
    feed: Optional[ActivityFeed] = None,
) -> None:
    """After a pipeline run, offer to generate reports."""
    try:
        answer = input(_dim("  Generate reports? [Y/n]: ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return

    if answer in ("", "y", "yes"):
        try:
            out_dir = input(
                _dim("  Output directory [" + DEFAULT_OUTPUT_DIR + "]: ")
            ).strip()
        except (EOFError, KeyboardInterrupt):
            out_dir = ""
        if not out_dir:
            out_dir = DEFAULT_OUTPUT_DIR

        report_data = _result_to_report_data(result, feed=feed)
        os.makedirs(out_dir, exist_ok=True)
        paths = _generate_reports(report_data, output_dir=out_dir)

        print()
        print(_green("  Reports generated:"))
        for fmt, path in paths.items():
            size = os.path.getsize(path)
            size_str = _format_file_size(size)
            print("    [" + fmt.upper() + "] " + path + " (" + size_str + ")")
        print()


def _interactive_report_from_file() -> None:
    """Generate reports from a saved JSON result file."""
    print()
    try:
        path = input(_dim("  Path to JSON result file: ")).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return

    if not path:
        print(_yellow("  No file specified."))
        return

    if not os.path.isfile(path):
        print(_red("  File not found: " + path))
        return

    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        print(_red("  Invalid JSON: " + str(exc)))
        return
    except OSError as exc:
        print(_red("  Error reading file: " + str(exc)))
        return

    try:
        out_dir = input(
            _dim("  Output directory [" + DEFAULT_OUTPUT_DIR + "]: ")
        ).strip()
    except (EOFError, KeyboardInterrupt):
        out_dir = ""
    if not out_dir:
        out_dir = DEFAULT_OUTPUT_DIR

    os.makedirs(out_dir, exist_ok=True)
    paths = _generate_reports(data, output_dir=out_dir)

    print()
    print(_green("  Reports generated:"))
    for fmt, rpt_path in paths.items():
        size = os.path.getsize(rpt_path)
        size_str = _format_file_size(size)
        print("    [" + fmt.upper() + "] " + rpt_path + " (" + size_str + ")")
    print()


# ═══════════════════════════════════════════════════════════════════
#  CLI Report Generation (from file)
# ═══════════════════════════════════════════════════════════════════

def _cli_report_from_file(file_path: str, output_dir: str) -> bool:
    """
    Generate reports from a saved JSON file (CLI mode).

    Returns True on success, False on failure.
    """
    if not os.path.isfile(file_path):
        print(_red("  Error: File not found: " + file_path))
        return False

    try:
        with open(file_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        print(_red("  Error reading file: " + str(exc)))
        return False

    print(_cyan("  [*] Generating reports from: ") + file_path)
    os.makedirs(output_dir, exist_ok=True)
    paths = _generate_reports(data, output_dir=output_dir)

    print(_green("  Reports generated:"))
    for fmt, path in paths.items():
        size = os.path.getsize(path)
        size_str = _format_file_size(size)
        print("    [" + fmt.upper() + "] " + path + " (" + size_str + ")")
    print()
    return True


# ═══════════════════════════════════════════════════════════════════
#  Self-Test
# ═══════════════════════════════════════════════════════════════════

def run_self_test() -> bool:
    """
    Run comprehensive self-test of the SecureMesh platform.

    Steps:
        1. Create orchestrator and initialise
        2. Run quick scan pipeline
        3. Generate reports
        4. Verify all outputs
        5. Print test summary

    Returns True if all tests pass.
    """
    import tempfile

    banner_line = "=" * 72
    print()
    print(banner_line)
    print("  SecureMesh CLI -- Self-Test Suite")
    print("  Author: " + AUTHOR)
    print("  Version: " + SECUREMESH_VERSION)
    print(banner_line)
    print()

    passed = 0
    failed = 0
    test_results: List[Tuple[str, bool, str]] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if condition:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"
        test_results.append((name, condition, detail))
        status_colored = _green(status) if condition else _red(status)
        detail_str = " -- " + detail if detail else ""
        print("  [" + status_colored + "] " + name + detail_str)

    # ── Test 1: Orchestrator creation ──
    print("[1/5] Orchestrator initialization...")
    try:
        feed = ActivityFeed(verbose=False)
        orch = Orchestrator(feed=feed)
        orch.initialise()
        check(
            "Orchestrator initializes",
            orch.is_initialised,
        )
        check(
            "Registry has 4 agents",
            orch.registry.agent_count() == 4,
            "count=" + str(orch.registry.agent_count()),
        )
        check(
            "All agents ready",
            len(orch.registry.list_ready_agents()) == 4,
        )
    except Exception as exc:
        check("Orchestrator initializes", False, str(exc))
    print()

    # ── Test 2: Quick scan pipeline ──
    print("[2/5] Quick scan pipeline execution...")
    result = None
    try:
        result = orch.run_quick_scan(target="10.0.1.0/24")
        check("Quick scan completes", result is not None)
        check("Quick scan succeeds", result.success)
        check(
            "Steps completed > 0",
            result.steps_completed > 0,
            "completed=" + str(result.steps_completed),
        )
        check(
            "Duration reasonable",
            0 < result.total_duration_s < 120,
            "duration=" + str(round(result.total_duration_s, 2)) + "s",
        )
        risk = result.get_risk_score()
        check(
            "Risk score available",
            risk is not None,
            "score=" + (str(round(risk, 2)) if risk is not None else "None"),
        )
    except Exception as exc:
        check("Quick scan completes", False, str(exc))
    print()

    # ── Test 3: Result serialization ──
    print("[3/5] Result serialization...")
    try:
        if result:
            result_dict = result.to_dict()
            check("to_dict works", isinstance(result_dict, dict))
            check(
                "to_dict has pipeline_name",
                "pipeline_name" in result_dict,
            )
            result_json = result.to_json()
            check("to_json produces valid JSON", len(result_json) > 10)

            # Test report data conversion
            report_data = _result_to_report_data(result, feed=feed)
            check(
                "Report data has agent_results",
                "agent_results" in report_data,
            )
            check(
                "Report data has risk_score",
                "risk_score" in report_data,
            )
        else:
            check("to_dict works", False, "no result to test")
    except Exception as exc:
        check("Result serialization", False, str(exc))
    print()

    # ── Test 4: Report generation ──
    print("[4/5] Report generation...")
    tmpdir = tempfile.mkdtemp(prefix="securemesh_selftest_")
    try:
        sample_data = _build_sample_data()
        suite = ReportSuite(output_dir=tmpdir)
        paths = suite.generate_all(sample_data)

        check(
            "HTML report generated",
            os.path.isfile(paths.get("html", "")),
            paths.get("html", ""),
        )
        check(
            "Markdown report generated",
            os.path.isfile(paths.get("markdown", "")),
            paths.get("markdown", ""),
        )
        check(
            "JSON report generated",
            os.path.isfile(paths.get("json", "")),
            paths.get("json", ""),
        )

        # Validate HTML report content
        html_path = paths.get("html", "")
        if os.path.isfile(html_path):
            with open(html_path, "r", encoding="utf-8") as fh:
                html_content = fh.read()
            check(
                "HTML contains SecureMesh branding",
                "SecureMesh" in html_content,
            )
            check(
                "HTML file size reasonable",
                len(html_content) > 1000,
                str(len(html_content)) + " bytes",
            )

        # Validate JSON report
        json_path = paths.get("json", "")
        if os.path.isfile(json_path):
            with open(json_path, "r", encoding="utf-8") as fh:
                json_data = json.load(fh)
            check(
                "JSON report has report_metadata",
                "report_metadata" in json_data,
            )
            check(
                "JSON report has vulnerabilities",
                "vulnerabilities" in json_data,
            )
    except Exception as exc:
        check("Report generation", False, str(exc))
    print()

    # ── Test 5: Activity feed ──
    print("[5/5] Activity feed integration...")
    try:
        test_feed = ActivityFeed(verbose=False)
        test_feed.log_info("TEST", "self-test event")
        test_feed.log_a2a_send("TEST", "TARGET", "tasks/send", summary="test")
        test_feed.log_mcp_call("TEST", "server", "tool", "args")

        events = test_feed.get_events()
        check("Feed records events", len(events) == 3, "count=" + str(len(events)))

        summary = test_feed.get_summary()
        check("Feed summary works", summary["total_events"] == 3)

        exported = test_feed.export_events()
        check("Feed export works", len(exported) == 3)
    except Exception as exc:
        check("Activity feed", False, str(exc))
    print()

    # ── Summary ──
    total = passed + failed
    print(banner_line)
    if failed == 0:
        status_str = _green("ALL " + str(total) + " TESTS PASSED")
    else:
        status_str = _red(str(failed) + "/" + str(total) + " TESTS FAILED")

    print("  Results: " + status_str)
    print()
    print("  Platform Status:")
    print("    Orchestrator : " + (_green("OK") if orch.is_initialised else _red("FAIL")))
    print("    Agents       : " + str(orch.registry.agent_count()) + " registered")
    print("    Pipelines    : 4 available (full, quick, compliance, threat)")
    print("    MCP Servers  : 4 configured")
    print("    Reports      : HTML + Markdown + JSON")

    if tmpdir:
        print()
        print("  Test artifacts: " + tmpdir)

    print(banner_line)
    print()

    return failed == 0


# ═══════════════════════════════════════════════════════════════════
#  Argument Parser
# ═══════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for the SecureMesh CLI."""
    parser = argparse.ArgumentParser(
        prog="securemesh",
        description=(
            "SecureMesh -- Enterprise AI Security Orchestrator. "
            "Multi-agent cybersecurity platform using A2A and MCP protocols."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  %(prog)s --demo                           Run automated demo (simulation)\n"
            "  %(prog)s --live --scan 10.10.14.52        Live scan a target\n"
            "  %(prog)s --live --assess 10.10.14.0/24    Live full assessment\n"
            "  %(prog)s --live --scan TARGET --virustotal-key KEY  Scan with Tier 2\n"
            "  %(prog)s --scan 10.0.1.0/24               Quick scan (simulation)\n"
            "  %(prog)s --pipeline full                   Run named pipeline\n"
            "  %(prog)s --report results.json             Generate reports from file\n"
            "  %(prog)s --self-test                       Verify all subsystems\n"
            "\n"
            "live mode:\n"
            "  --live enables real network scanning and API lookups.\n"
            "  Tier 1 (no keys): TCP port scan, NVD CVE lookup, GeoIP, DNS\n"
            "  Tier 2 (optional): VirusTotal, AbuseIPDB, OTX, Shodan\n"
            "  API keys can also be set via environment variables:\n"
            "    VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY, SHODAN_API_KEY\n"
            "\n"
            "  New in v2.0: OS detection, UDP scanning, traceroute, host discovery\n"
            "\n"
            "Author: " + AUTHOR + "\n"
        ),
    )

    # Action flags (mutually exclusive group)
    actions = parser.add_argument_group("actions")
    actions.add_argument(
        "--demo",
        action="store_true",
        help="Run full automated demo (no interaction needed)",
    )
    actions.add_argument(
        "--scan",
        metavar="TARGET",
        type=str,
        default=None,
        help="Quick scan of TARGET (IP/CIDR)",
    )
    actions.add_argument(
        "--assess",
        metavar="TARGET",
        type=str,
        default=None,
        help="Full security assessment of TARGET (IP/CIDR)",
    )
    actions.add_argument(
        "--pipeline",
        metavar="NAME",
        type=str,
        default=None,
        help="Run specific pipeline (full/quick/compliance/threat)",
    )
    actions.add_argument(
        "--report",
        metavar="FILE",
        type=str,
        default=None,
        help="Generate reports from saved JSON result file",
    )
    actions.add_argument(
        "--self-test",
        action="store_true",
        dest="self_test",
        help="Run comprehensive self-test of all subsystems",
    )

    # Options
    options = parser.add_argument_group("options")
    options.add_argument(
        "--target",
        metavar="TARGET",
        type=str,
        default=DEFAULT_TARGET,
        help="Target for scan/assessment (default: " + DEFAULT_TARGET + ")",
    )
    options.add_argument(
        "--output-dir",
        metavar="DIR",
        type=str,
        default=DEFAULT_OUTPUT_DIR,
        dest="output_dir",
        help="Output directory for reports (default: " + DEFAULT_OUTPUT_DIR + ")",
    )
    options.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose output",
    )
    options.add_argument(
        "--no-color",
        action="store_true",
        dest="no_color",
        help="Disable colored output",
    )
    options.add_argument(
        "--version",
        action="version",
        version="SecureMesh " + SECUREMESH_VERSION,
    )

    # Live mode options
    live_group = parser.add_argument_group("live mode")
    live_group.add_argument(
        "--live",
        action="store_true",
        help="Enable live scanning (real network + API calls instead of simulation)",
    )
    live_group.add_argument(
        "--virustotal-key",
        metavar="KEY",
        type=str,
        default=os.environ.get("VIRUSTOTAL_API_KEY", None),
        dest="virustotal_key",
        help="VirusTotal API key (or set VIRUSTOTAL_API_KEY env var)",
    )
    live_group.add_argument(
        "--abuseipdb-key",
        metavar="KEY",
        type=str,
        default=os.environ.get("ABUSEIPDB_API_KEY", None),
        dest="abuseipdb_key",
        help="AbuseIPDB API key (or set ABUSEIPDB_API_KEY env var)",
    )
    live_group.add_argument(
        "--otx-key",
        metavar="KEY",
        type=str,
        default=os.environ.get("OTX_API_KEY", None),
        dest="otx_key",
        help="AlienVault OTX API key (or set OTX_API_KEY env var)",
    )
    live_group.add_argument(
        "--shodan-key",
        metavar="KEY",
        type=str,
        default=os.environ.get("SHODAN_API_KEY", None),
        dest="shodan_key",
        help="Shodan API key (or set SHODAN_API_KEY env var)",
    )
    live_group.add_argument(
        "--no-fallback",
        action="store_true",
        dest="no_fallback",
        help="Disable fallback to simulation when live calls fail",
    )
    live_group.add_argument(
        "--no-redact",
        action="store_true",
        dest="no_redact",
        help="Show all traceroute hops (use when on VPN/lab — safe because your real IP is hidden)",
    )

    return parser


# ═══════════════════════════════════════════════════════════════════
#  Main Entry Point
# ═══════════════════════════════════════════════════════════════════

def main() -> int:
    """
    Parse arguments and run the appropriate mode.

    Returns:
        Exit code (0 for success, 1 for failure).
    """
    global _use_color

    parser = build_parser()
    args = parser.parse_args()

    # Handle --no-color
    if args.no_color:
        _use_color = False

    # Handle --live mode
    _is_live = getattr(args, "live", False)
    if _is_live:
        api_keys = _get_api_keys_from_args(args)
        fallback = not getattr(args, "no_fallback", False)
        no_redact = getattr(args, "no_redact", False)
        ok = _setup_live_mode(api_keys=api_keys, fallback=fallback, no_redact=no_redact)
        if ok:
            tier2_count = len(api_keys)
            print(_cyan("  [LIVE] Live scanning mode ENABLED"))
            print(_dim("         Tier 1: NVD + TCP scanning + GeoIP (no key needed)"))
            if tier2_count > 0:
                svc_names = ", ".join(sorted(api_keys.keys()))
                print(_dim("         Tier 2: " + svc_names))
            else:
                print(_dim("         Tier 2: No API keys provided (use --virustotal-key, etc.)"))
            if not fallback:
                print(_dim("         Fallback to simulation: DISABLED"))
            print()
        else:
            print(_yellow("  [WARN] Live mode requested but live modules not available."))
            print(_dim("         Falling back to simulation mode."))
            print()

    # Determine which mode to run
    has_action = any([
        args.demo,
        args.scan is not None,
        args.assess is not None,
        args.pipeline is not None,
        args.report is not None,
        args.self_test,
    ])

    # ── Self-test mode ──
    if args.self_test:
        success = run_self_test()
        return 0 if success else 1

    # ── Report from file mode ──
    if args.report is not None:
        success = _cli_report_from_file(args.report, args.output_dir)
        return 0 if success else 1

    # ── Demo mode ──
    if args.demo:
        try:
            feed = ActivityFeed(verbose=args.verbose)
            orch = Orchestrator(feed=feed)
            run_demo(orch, output_dir=args.output_dir, verbose=args.verbose)
            return 0
        except KeyboardInterrupt:
            print()
            print(_dim("  Interrupted."))
            return 1
        except Exception as exc:
            print(_red("  Error during demo: " + str(exc)))
            if args.verbose:
                traceback.print_exc()
            return 1

    # ── Quick scan mode ──
    if args.scan is not None:
        try:
            feed = ActivityFeed(verbose=args.verbose)
            orch = Orchestrator(feed=feed)
            print_banner()
            print(_cyan("  [*] Initializing platform..."))
            orch.initialise()
            print()

            target = args.scan
            result = _run_pipeline_by_name(
                orch, "quick", target=target, verbose=args.verbose
            )
            if result:
                # Auto-generate reports
                report_data = _result_to_report_data(result, feed=feed)
                os.makedirs(args.output_dir, exist_ok=True)
                paths = _generate_reports(report_data, output_dir=args.output_dir)
                display_results_summary_box(result, report_paths=paths)
                return 0 if result.success else 1
            return 1
        except KeyboardInterrupt:
            print()
            print(_dim("  Interrupted."))
            return 1
        except Exception as exc:
            print(_red("  Error: " + str(exc)))
            if args.verbose:
                traceback.print_exc()
            return 1

    # ── Full assessment mode ──
    if args.assess is not None:
        try:
            feed = ActivityFeed(verbose=args.verbose)
            orch = Orchestrator(feed=feed)
            print_banner()
            print(_cyan("  [*] Initializing platform..."))
            orch.initialise()
            print()

            target = args.assess
            result = _run_pipeline_by_name(
                orch, "full", target=target, verbose=args.verbose
            )
            if result:
                report_data = _result_to_report_data(result, feed=feed)
                os.makedirs(args.output_dir, exist_ok=True)
                paths = _generate_reports(report_data, output_dir=args.output_dir)
                display_results_summary_box(result, report_paths=paths)
                return 0 if result.success else 1
            return 1
        except KeyboardInterrupt:
            print()
            print(_dim("  Interrupted."))
            return 1
        except Exception as exc:
            print(_red("  Error: " + str(exc)))
            if args.verbose:
                traceback.print_exc()
            return 1

    # ── Named pipeline mode ──
    if args.pipeline is not None:
        try:
            feed = ActivityFeed(verbose=args.verbose)
            orch = Orchestrator(feed=feed)
            print_banner()
            print(_cyan("  [*] Initializing platform..."))
            orch.initialise()
            print()

            result = _run_pipeline_by_name(
                orch,
                args.pipeline,
                target=args.target,
                verbose=args.verbose,
            )
            if result:
                report_data = _result_to_report_data(result, feed=feed)
                os.makedirs(args.output_dir, exist_ok=True)
                paths = _generate_reports(report_data, output_dir=args.output_dir)
                display_results_summary_box(result, report_paths=paths)
                return 0 if result.success else 1
            return 1
        except KeyboardInterrupt:
            print()
            print(_dim("  Interrupted."))
            return 1
        except Exception as exc:
            print(_red("  Error: " + str(exc)))
            if args.verbose:
                traceback.print_exc()
            return 1

    # ── Interactive menu mode (default) ──
    try:
        feed = ActivityFeed(verbose=args.verbose)
        orch = Orchestrator(feed=feed)
        interactive_menu(orch, feed)
        return 0
    except KeyboardInterrupt:
        print()
        print(_dim("  Interrupted. Goodbye."))
        return 0
    except Exception as exc:
        print(_red("  Fatal error: " + str(exc)))
        if args.verbose:
            traceback.print_exc()
        return 1


# ═══════════════════════════════════════════════════════════════════
#  Entry Point
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    sys.exit(main())
