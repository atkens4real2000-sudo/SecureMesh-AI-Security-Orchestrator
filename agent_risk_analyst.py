"""
SecureMesh -- RISK_ANALYST A2A Agent.

Risk Analysis & Executive Reporting Agent for the SecureMesh cybersecurity
platform.  Synthesises results from RECON, COMPLIANCE, and THREAT_INTEL
agents into unified risk assessments with executive-level reporting.

This agent does NOT connect to MCP servers directly.  It operates purely on
A2A data (artifacts, messages) produced by upstream agents.

Relies *only* on the Python standard library (no pip dependencies).

Author: Akintade Akinokun
"""

from __future__ import annotations

import datetime
import json
import logging
import math
import uuid
from typing import Any, Dict, List, Optional, Tuple

from a2a_protocol import (
    A2AAgent,
    A2AClient,
    AgentCard,
    AgentCapabilities,
    AgentSkill,
    Artifact,
    A2ATask,
    Message,
    MessagePart,
    TaskStatus,
    TASK_SUBMITTED,
    TASK_WORKING,
    TASK_COMPLETED,
    TASK_FAILED,
    create_agent_card,
    create_security_skill,
    create_task,
)

# ---------------------------------------------------------------------------
# Logger
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Agent Card
# ---------------------------------------------------------------------------

RISK_ANALYST_CARD: AgentCard = create_agent_card(
    name="RISK_ANALYST",
    description="Risk Analysis & Executive Reporting Agent",
    skills=[
        create_security_skill(
            "risk-score",
            "Risk Scoring",
            "Calculate comprehensive risk scores from multi-source security data",
            tags=["risk", "scoring", "analysis"],
            examples=[
                "Calculate risk score from assessment data",
                "What's our overall risk level?",
            ],
        ),
        create_security_skill(
            "risk-prioritize",
            "Risk Prioritization",
            "Prioritize risks by business impact, likelihood, and severity",
            tags=["risk", "prioritization", "business-impact"],
            examples=[
                "Prioritize our top risks",
                "What should we fix first?",
            ],
        ),
        create_security_skill(
            "executive-summary",
            "Executive Summary",
            "Generate executive-level risk summary with recommendations",
            tags=["risk", "executive", "reporting"],
            examples=[
                "Generate executive risk summary",
                "Prepare board-level risk report",
            ],
        ),
    ],
    version="1.0.0",
)


# =========================================================================
#  RiskAnalystAgent
# =========================================================================

class RiskAnalystAgent(A2AAgent):
    """Risk Analysis & Executive Reporting Agent.

    This agent synthesises results from other agents (RECON, COMPLIANCE,
    THREAT_INTEL) into unified risk assessments.  It does NOT use MCP
    directly -- it operates purely on A2A data (artifacts, messages)
    from upstream agents.
    """

    COLOR = "\033[93m"   # Yellow
    RESET = "\033[0m"

    # -- Risk weight configuration -------------------------------------------

    VULN_WEIGHT: float = 0.35
    COMPLIANCE_WEIGHT: float = 0.30
    THREAT_WEIGHT: float = 0.25
    EXPOSURE_WEIGHT: float = 0.10

    # -- Severity multipliers for vulnerability scoring ----------------------

    SEVERITY_MULTIPLIERS: Dict[str, float] = {
        "CRITICAL": 10.0,
        "HIGH": 7.0,
        "MEDIUM": 4.0,
        "LOW": 1.5,
        "INFO": 0.5,
    }

    # -- Grade thresholds (higher score = more risk) -------------------------

    GRADE_THRESHOLDS: List[Tuple[float, str]] = [
        (20.0, "A"),
        (40.0, "B"),
        (60.0, "C"),
        (80.0, "D"),
    ]
    # Anything above 80 is "F"

    # -- Effort estimation constants -----------------------------------------

    EFFORT_MAP: Dict[str, float] = {
        "CRITICAL": 8.0,    # hours per finding
        "HIGH": 4.0,
        "MEDIUM": 2.0,
        "LOW": 0.5,
    }

    # -----------------------------------------------------------------------
    #  Construction
    # -----------------------------------------------------------------------

    def __init__(self, feed: Any = None) -> None:
        super().__init__(RISK_ANALYST_CARD, feed=feed)
        self._risk_history: List[Dict[str, Any]] = []

    # -----------------------------------------------------------------------
    #  Main task processor
    # -----------------------------------------------------------------------

    def process_task(self, task: A2ATask) -> A2ATask:
        """Main task processor -- synthesise data from other agents."""

        self._feed_log(
            "risk_analysis_start",
            "RISK_ANALYST processing task",
            data={"task_id": task.id},
        )

        # Extract combined data from task messages
        combined_data = self._extract_all_agent_data(task)

        # Determine which skill to invoke based on user message
        user_text = ""
        for msg in task.messages:
            if msg.role == "user":
                user_text = msg.get_text().lower()
                break

        try:
            if "prioriti" in user_text:
                result = self._handle_prioritize(combined_data, task)
            elif "executive" in user_text or "summary" in user_text or "report" in user_text:
                result = self._handle_executive_summary(combined_data, task)
            elif "full" in user_text and "analysis" in user_text:
                result = self._handle_full_analysis(combined_data, task)
            else:
                # Default: risk scoring
                result = self._handle_risk_score(combined_data, task)

            task.update_status(
                TASK_COMPLETED,
                Message.text("agent", "Risk analysis completed successfully."),
            )

        except Exception as exc:
            logger.exception("Risk analysis failed: %s", exc)
            task.update_status(
                TASK_FAILED,
                Message.text("agent", "Risk analysis failed: {}".format(exc)),
            )

        return task

    # -----------------------------------------------------------------------
    #  Skill handlers
    # -----------------------------------------------------------------------

    def _handle_risk_score(self, data: dict, task: A2ATask) -> dict:
        """Handle the risk-score skill."""
        score_result = self._calculate_risk_score(data)
        task.add_artifact(
            Artifact.from_data(
                "risk-score",
                score_result,
                description="Comprehensive risk score analysis",
            )
        )
        summary_text = self._format_risk_score_text(score_result)
        task.add_message(Message.text("agent", summary_text))
        return score_result

    def _handle_prioritize(self, data: dict, task: A2ATask) -> list:
        """Handle the risk-prioritize skill."""
        prioritized = self._prioritize_risks(data)
        task.add_artifact(
            Artifact.from_data(
                "risk-priorities",
                {"prioritized_risks": prioritized},
                description="Prioritized risk list by business impact",
            )
        )
        summary_text = self._format_prioritized_text(prioritized)
        task.add_message(Message.text("agent", summary_text))
        return prioritized

    def _handle_executive_summary(self, data: dict, task: A2ATask) -> dict:
        """Handle the executive-summary skill."""
        exec_summary = self._generate_executive_summary(data)
        task.add_artifact(
            Artifact.from_data(
                "executive-summary",
                exec_summary,
                description="Executive-level risk assessment summary",
            )
        )
        summary_text = self._format_executive_text(exec_summary)
        task.add_message(Message.text("agent", summary_text))
        return exec_summary

    def _handle_full_analysis(self, data: dict, task: A2ATask) -> dict:
        """Handle a full analysis combining all three skills."""
        score_result = self._calculate_risk_score(data)
        prioritized = self._prioritize_risks(data)
        exec_summary = self._generate_executive_summary(data)

        full_result = {
            "risk_score": score_result,
            "prioritized_risks": prioritized,
            "executive_summary": exec_summary,
        }

        task.add_artifact(
            Artifact.from_data(
                "full-risk-analysis",
                full_result,
                description="Complete risk analysis with scores, priorities, and executive summary",
            )
        )
        task.add_message(
            Message.text("agent", "Full risk analysis completed with scoring, "
                         "prioritization, and executive summary.")
        )
        return full_result

    # =====================================================================
    #  Core Analysis Methods
    # =====================================================================

    def _calculate_risk_score(self, data: dict) -> dict:
        """Calculate weighted risk score from multi-source data.

        Input *data* is the combined agent result dict with optional keys
        ``recon``, ``compliance``, and ``threat_intel``.

        Returns a dict with overall score, grade, category breakdown,
        trend, and confidence.
        """
        recon = self._extract_recon_data(data)
        compliance = self._extract_compliance_data(data)
        threat = self._extract_threat_data(data)

        # Individual category scores
        vuln_score = self._score_vulnerabilities(recon)
        compliance_score = self._score_compliance(compliance)
        threat_score = self._score_threats(threat)
        exposure_score = self._score_exposure(recon)

        # Weighted overall
        overall = (
            self.VULN_WEIGHT * vuln_score
            + self.COMPLIANCE_WEIGHT * compliance_score
            + self.THREAT_WEIGHT * threat_score
            + self.EXPOSURE_WEIGHT * exposure_score
        )

        overall = min(100.0, max(0.0, round(overall, 1)))
        grade = self._determine_grade(overall)
        confidence = self._calculate_confidence(data)
        trend = self._determine_trend(overall)

        # Store in history for future trend analysis
        self._risk_history.append({
            "score": overall,
            "timestamp": datetime.datetime.now().isoformat(),
            "category_scores": {
                "vulnerability": round(vuln_score, 1),
                "compliance": round(compliance_score, 1),
                "threat": round(threat_score, 1),
                "exposure": round(exposure_score, 1),
            },
        })

        return {
            "overall_score": overall,
            "grade": grade,
            "category_scores": {
                "vulnerability": round(vuln_score, 1),
                "compliance": round(compliance_score, 1),
                "threat": round(threat_score, 1),
                "exposure": round(exposure_score, 1),
            },
            "category_weights": {
                "vulnerability": self.VULN_WEIGHT,
                "compliance": self.COMPLIANCE_WEIGHT,
                "threat": self.THREAT_WEIGHT,
                "exposure": self.EXPOSURE_WEIGHT,
            },
            "trend": trend,
            "confidence": confidence,
            "assessment_time": datetime.datetime.now().isoformat(),
        }

    def _prioritize_risks(self, data: dict) -> list:
        """Prioritize all identified risks by business impact.

        Returns a sorted list of risk entries ranked by composite risk
        rating (severity * likelihood * business impact factor).
        """
        risks: List[Dict[str, Any]] = []

        recon = self._extract_recon_data(data)
        compliance = self._extract_compliance_data(data)
        threat = self._extract_threat_data(data)

        # -- Vulnerability risks ---------------------------------------------
        critical_vulns = recon.get("critical_vulns", [])
        for vuln in critical_vulns:
            cvss = vuln.get("cvss", 9.0)
            cve = vuln.get("cve_id", "Unknown CVE")
            host = vuln.get("host", "unknown")
            risks.append({
                "category": "vulnerability",
                "title": "Critical vulnerability {} on {}".format(cve, host),
                "severity": "CRITICAL",
                "business_impact": "HIGH" if cvss >= 9.0 else "MEDIUM",
                "likelihood": "HIGH",
                "risk_rating": round(min(cvss * 1.0, 10.0), 1),
                "affected_assets": [host],
                "remediation": "Apply vendor patch for {} immediately".format(cve),
                "estimated_effort": "4 hours",
            })

        vuln_counts = recon.get("vulnerabilities", {})
        high_count = vuln_counts.get("HIGH", 0)
        if high_count > 0:
            risks.append({
                "category": "vulnerability",
                "title": "{} high-severity vulnerabilities detected".format(high_count),
                "severity": "HIGH",
                "business_impact": "HIGH",
                "likelihood": "MEDIUM",
                "risk_rating": 7.5,
                "affected_assets": recon.get("affected_hosts", ["multiple hosts"]),
                "remediation": "Prioritize patching high-severity vulnerabilities within 72 hours",
                "estimated_effort": "{} hours".format(int(high_count * 4)),
            })

        medium_count = vuln_counts.get("MEDIUM", 0)
        if medium_count > 0:
            risks.append({
                "category": "vulnerability",
                "title": "{} medium-severity vulnerabilities detected".format(medium_count),
                "severity": "MEDIUM",
                "business_impact": "MEDIUM",
                "likelihood": "MEDIUM",
                "risk_rating": 5.0,
                "affected_assets": ["multiple hosts"],
                "remediation": "Schedule patching within standard maintenance window",
                "estimated_effort": "{} hours".format(int(medium_count * 2)),
            })

        # -- Exposure risks --------------------------------------------------
        exposed = recon.get("exposed_services", [])
        high_risk_services = [s for s in exposed if s in ("rdp", "smb", "telnet", "ftp")]
        if high_risk_services:
            svc_list = ", ".join(high_risk_services)
            risks.append({
                "category": "vulnerability",
                "title": "High-risk services exposed: {}".format(svc_list),
                "severity": "HIGH",
                "business_impact": "HIGH",
                "likelihood": "HIGH",
                "risk_rating": 8.0,
                "affected_assets": ["network perimeter"],
                "remediation": "Restrict or disable {} services; implement network segmentation".format(svc_list),
                "estimated_effort": "8 hours",
            })

        # -- Compliance risks ------------------------------------------------
        critical_gaps = compliance.get("critical_gaps", [])
        for gap in critical_gaps:
            control = gap.get("control", "Unknown")
            framework = gap.get("framework", "Unknown")
            gap_desc = gap.get("gap", "Unspecified control gap")
            risks.append({
                "category": "compliance",
                "title": "{} gap: {} ({})".format(framework, control, gap_desc),
                "severity": "HIGH",
                "business_impact": "HIGH",
                "likelihood": "MEDIUM",
                "risk_rating": 7.0,
                "affected_assets": ["organisation-wide"],
                "remediation": "Implement control {} per {} requirements".format(control, framework),
                "estimated_effort": "16 hours",
            })

        # Add risks for low-scoring frameworks
        for fw_name, fw_data in compliance.get("frameworks", {}).items():
            score = fw_data.get("score", 100.0)
            if score < 60.0:
                risks.append({
                    "category": "compliance",
                    "title": "{} compliance critically low at {:.0f}%".format(fw_name, score),
                    "severity": "HIGH",
                    "business_impact": "HIGH",
                    "likelihood": "HIGH",
                    "risk_rating": round(max(0, (100 - score)) / 10.0, 1),
                    "affected_assets": ["organisation-wide"],
                    "remediation": "Conduct focused {} gap remediation programme".format(fw_name),
                    "estimated_effort": "40 hours",
                })
            elif score < 75.0:
                risks.append({
                    "category": "compliance",
                    "title": "{} compliance below target at {:.0f}%".format(fw_name, score),
                    "severity": "MEDIUM",
                    "business_impact": "MEDIUM",
                    "likelihood": "MEDIUM",
                    "risk_rating": round(max(0, (100 - score)) / 15.0, 1),
                    "affected_assets": ["organisation-wide"],
                    "remediation": "Address remaining {} control gaps".format(fw_name),
                    "estimated_effort": "24 hours",
                })

        # -- Threat intelligence risks ---------------------------------------
        matched_actors = threat.get("matched_actors", [])
        for actor in matched_actors:
            risks.append({
                "category": "threat",
                "title": "Threat actor {} activity correlated with environment".format(actor),
                "severity": "CRITICAL",
                "business_impact": "CRITICAL",
                "likelihood": "MEDIUM",
                "risk_rating": 9.0,
                "affected_assets": ["enterprise-wide"],
                "remediation": "Implement IOC-based detection rules for {}; review threat hunt findings".format(actor),
                "estimated_effort": "12 hours",
            })

        ioc_matches = threat.get("ioc_matches", 0)
        if ioc_matches > 0:
            risks.append({
                "category": "threat",
                "title": "{} indicators of compromise matched in environment".format(ioc_matches),
                "severity": "CRITICAL" if ioc_matches >= 5 else "HIGH",
                "business_impact": "CRITICAL" if ioc_matches >= 5 else "HIGH",
                "likelihood": "HIGH",
                "risk_rating": min(10.0, 6.0 + ioc_matches * 0.5),
                "affected_assets": ["monitored infrastructure"],
                "remediation": "Investigate all IOC matches; initiate incident response if confirmed",
                "estimated_effort": "{} hours".format(ioc_matches * 4),
            })

        active_campaigns = threat.get("active_campaigns", 0)
        if active_campaigns > 0:
            risks.append({
                "category": "threat",
                "title": "{} active threat campaigns targeting similar organisations".format(active_campaigns),
                "severity": "HIGH",
                "business_impact": "HIGH",
                "likelihood": "MEDIUM",
                "risk_rating": 7.5,
                "affected_assets": ["enterprise-wide"],
                "remediation": "Review defensive posture against campaign TTPs; update detection signatures",
                "estimated_effort": "8 hours",
            })

        # Sort by risk_rating descending, then severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        risks.sort(
            key=lambda r: (-r.get("risk_rating", 0), severity_order.get(r.get("severity", "LOW"), 4))
        )

        # Assign ranks
        for idx, risk in enumerate(risks, 1):
            risk["rank"] = idx

        return risks

    def _generate_executive_summary(self, data: dict) -> dict:
        """Generate a board-level executive summary.

        Combines risk scoring, prioritization, and recommendations into
        a single executive-friendly document.
        """
        score_result = self._calculate_risk_score(data)
        prioritized = self._prioritize_risks(data)
        recon = self._extract_recon_data(data)
        compliance = self._extract_compliance_data(data)
        threat = self._extract_threat_data(data)
        recommendations = self._generate_recommendations(data, score_result)
        effort = self._estimate_remediation_effort(prioritized)

        # Key findings (top 5)
        key_findings: List[str] = []
        vuln_counts = recon.get("vulnerabilities", {})
        total_vulns = sum(vuln_counts.values())
        crit_vulns = vuln_counts.get("CRITICAL", 0)

        if crit_vulns > 0:
            key_findings.append(
                "{} critical vulnerabilities require immediate remediation".format(crit_vulns)
            )

        if total_vulns > 0:
            key_findings.append(
                "{} total vulnerabilities identified across {} hosts".format(
                    total_vulns, recon.get("hosts_scanned", "unknown")
                )
            )

        exposed = recon.get("exposed_services", [])
        high_risk_svc = [s for s in exposed if s in ("rdp", "smb", "telnet", "ftp")]
        if high_risk_svc:
            svc_str = ", ".join(high_risk_svc)
            key_findings.append(
                "High-risk services ({}) exposed on network perimeter".format(svc_str)
            )

        critical_gaps = compliance.get("critical_gaps", [])
        if critical_gaps:
            key_findings.append(
                "{} critical compliance control gaps identified".format(len(critical_gaps))
            )

        matched_actors = threat.get("matched_actors", [])
        if matched_actors:
            actors_str = ", ".join(matched_actors)
            key_findings.append(
                "Threat actor activity ({}) correlated with environment".format(actors_str)
            )

        # Pad to at least 5 findings
        default_findings = [
            "Attack surface includes {} open ports across scanned hosts".format(
                recon.get("total_ports_open", 0)
            ),
            "Overall risk posture assessed at grade {} ({}/100)".format(
                score_result["grade"], score_result["overall_score"]
            ),
            "Risk trend is {}".format(score_result["trend"]),
        ]
        for finding in default_findings:
            if len(key_findings) >= 5:
                break
            key_findings.append(finding)

        # Compliance posture
        compliance_posture: Dict[str, Any] = {}
        for fw_name, fw_data in compliance.get("frameworks", {}).items():
            compliance_posture[fw_name] = {
                "score": fw_data.get("score", 0.0),
                "gaps": fw_data.get("gaps", 0),
                "total_controls": fw_data.get("total", 0),
            }

        # Threat landscape
        threat_landscape = {
            "threat_level": threat.get("threat_level", "UNKNOWN"),
            "active_threat_actors": matched_actors,
            "ioc_matches": threat.get("ioc_matches", 0),
            "active_campaigns": threat.get("active_campaigns", 0),
            "assessment": self._assess_threat_landscape(threat),
        }

        # Metrics
        metrics = {
            "total_vulnerabilities": total_vulns,
            "critical_vulnerabilities": crit_vulns,
            "high_vulnerabilities": vuln_counts.get("HIGH", 0),
            "compliance_score": self._average_compliance_score(compliance),
            "threat_level": threat.get("threat_level", "UNKNOWN"),
            "assets_at_risk": recon.get("high_value_targets", 0),
            "hosts_scanned": recon.get("hosts_scanned", 0),
            "open_ports": recon.get("total_ports_open", 0),
            "exposed_services": len(exposed),
        }

        # Next steps
        next_steps = self._determine_next_steps(score_result, prioritized, effort)

        return {
            "title": "Enterprise Security Risk Assessment",
            "date": datetime.datetime.now().strftime("%Y-%m-%d"),
            "risk_score": score_result["overall_score"],
            "risk_grade": score_result["grade"],
            "risk_trend": score_result["trend"],
            "confidence": score_result["confidence"],
            "key_findings": key_findings[:5],
            "compliance_posture": compliance_posture,
            "threat_landscape": threat_landscape,
            "top_recommendations": recommendations[:5],
            "metrics": metrics,
            "remediation_effort": effort,
            "next_steps": next_steps,
            "category_breakdown": score_result["category_scores"],
        }

    # =====================================================================
    #  Data Extraction from Agent Results
    # =====================================================================

    def _extract_recon_data(self, data: dict) -> dict:
        """Extract structured data from RECON agent results.

        Handles both the canonical format and the actual RECON artifact
        format which uses different key names.
        """
        recon = data.get("recon", {})

        # Derive hosts_scanned from multiple possible keys
        hosts_scanned = (
            recon.get("hosts_scanned", 0)
            or recon.get("hosts_discovered", 0)
            or len(recon.get("port_scan_results", []))
        )

        # Derive total open ports
        total_ports = (
            recon.get("total_ports_open", 0)
            or recon.get("total_open_ports", 0)
        )

        # Derive vulnerability data from risk_summary or direct keys
        risk_summary = recon.get("risk_summary", {})
        severity = risk_summary.get("severity_breakdown", {})
        vuln_dict = recon.get("vulnerabilities", {})
        if not vuln_dict and severity:
            vuln_dict = {
                "CRITICAL": severity.get("CRITICAL", severity.get("critical", 0)),
                "HIGH": severity.get("HIGH", severity.get("high", 0)),
                "MEDIUM": severity.get("MEDIUM", severity.get("medium", 0)),
                "LOW": severity.get("LOW", severity.get("low", 0)),
                "total": recon.get("total_vulnerabilities", 0),
            }

        # Derive critical vulns from vulnerability correlation
        critical_vulns = recon.get("critical_vulns", [])
        if not critical_vulns:
            for corr in recon.get("vulnerability_correlation", []):
                for finding in corr.get("findings", []):
                    sev = str(finding.get("severity", "")).upper()
                    if sev == "CRITICAL":
                        critical_vulns.append(finding)

        # Derive exposed services (as name strings for risk scoring)
        exposed = recon.get("exposed_services", [])
        if not exposed:
            for sr in recon.get("service_results", []):
                for svc in sr.get("services", []):
                    if isinstance(svc, dict):
                        svc_name = svc.get("service", svc.get("name", ""))
                        if svc_name:
                            exposed.append(svc_name)
                    elif isinstance(svc, str):
                        exposed.append(svc)
            # Also extract from port_scan_results
            if not exposed:
                for psr in recon.get("port_scan_results", []):
                    for port_info in psr.get("open_ports", []):
                        if isinstance(port_info, dict):
                            svc_name = port_info.get("service", "")
                            if svc_name:
                                exposed.append(svc_name)

        # Carry over the risk_score if RECON already computed one
        recon_risk_score = risk_summary.get("risk_score", 0)

        return {
            "hosts_scanned": hosts_scanned,
            "total_ports_open": total_ports,
            "vulnerabilities": vuln_dict,
            "critical_vulns": critical_vulns,
            "exposed_services": exposed,
            "high_value_targets": recon.get("high_value_targets", 0),
            "affected_hosts": recon.get("affected_hosts", []),
            "os_distribution": recon.get("os_distribution", {}),
            "network_segments": recon.get("network_segments", []),
            "recon_risk_score": recon_risk_score,
        }

    def _extract_compliance_data(self, data: dict) -> dict:
        """Extract structured data from COMPLIANCE agent results."""
        compliance = data.get("compliance", {})
        frameworks: Dict[str, Any] = {}
        critical_gaps: List[Dict[str, Any]] = []

        # Build framework map from known keys
        known_frameworks = ["nist_csf", "iso_27001", "cmmc", "pci_dss", "hipaa", "sox"]
        for fw in known_frameworks:
            if fw in compliance:
                fw_data = compliance[fw]
                frameworks[fw.upper().replace("_", " ")] = {
                    "score": fw_data.get("score", 0.0),
                    "gaps": fw_data.get("gaps", 0),
                    "total": fw_data.get("total", 0),
                }

        # If no known frameworks found, try iterating all keys
        if not frameworks:
            for key, val in compliance.items():
                if isinstance(val, dict) and "score" in val:
                    frameworks[key.upper().replace("_", " ")] = {
                        "score": val.get("score", 0.0),
                        "gaps": val.get("gaps", 0),
                        "total": val.get("total", 0),
                    }

        critical_gaps = compliance.get("critical_gaps", [])

        return {
            "frameworks": frameworks,
            "critical_gaps": critical_gaps,
            "total_frameworks": len(frameworks),
        }

    def _extract_threat_data(self, data: dict) -> dict:
        """Extract structured data from THREAT_INTEL agent results."""
        threat = data.get("threat_intel", {})
        return {
            "threat_level": threat.get("threat_level", "UNKNOWN"),
            "ioc_matches": threat.get("ioc_matches", 0),
            "matched_actors": threat.get("matched_actors", []),
            "active_campaigns": threat.get("active_campaigns", 0),
            "high_confidence_iocs": threat.get("high_confidence_iocs", 0),
            "threat_score": threat.get("threat_score", 0),
            "ttps_observed": threat.get("ttps_observed", []),
            "targeted_sectors": threat.get("targeted_sectors", []),
        }

    def _extract_all_agent_data(self, task: A2ATask) -> dict:
        """Extract data from all message parts and artifacts in the task.

        Looks through messages for data parts tagged by source agent,
        and through artifacts for structured results.
        """
        combined: Dict[str, Any] = {}

        # Scan message data parts
        for msg in task.messages:
            msg_data = msg.get_data()
            if msg_data is not None:
                # Check if top-level keys correspond to agent names
                for agent_key in ("recon", "compliance", "threat_intel"):
                    if agent_key in msg_data:
                        combined[agent_key] = msg_data[agent_key]
                # If the data itself looks like agent output, wrap it
                if not combined and "source_agent" in msg_data:
                    source = msg_data["source_agent"].lower()
                    combined[source] = msg_data.get("results", msg_data)

        # Scan artifacts
        for artifact in task.artifacts:
            art_data = artifact.get_data()
            if art_data is not None:
                for agent_key in ("recon", "compliance", "threat_intel"):
                    if agent_key in art_data:
                        combined.setdefault(agent_key, {}).update(art_data[agent_key])

        return combined

    # =====================================================================
    #  Scoring Helpers
    # =====================================================================

    def _score_vulnerabilities(self, vuln_data: dict) -> float:
        """Score 0-100 based on vulnerability severity distribution.

        Uses weighted counts: each severity level contributes proportionally
        to a maximum theoretical score, then normalised to 0-100.
        """
        counts = vuln_data.get("vulnerabilities", {})
        if not counts:
            return 0.0

        weighted_sum = 0.0
        for severity, multiplier in self.SEVERITY_MULTIPLIERS.items():
            count = counts.get(severity, 0)
            weighted_sum += count * multiplier

        # Critical vulns with high CVSS get extra weight
        critical_vulns = vuln_data.get("critical_vulns", [])
        for cv in critical_vulns:
            cvss = cv.get("cvss", 0.0)
            if cvss >= 9.5:
                weighted_sum += 5.0  # Extra penalty for near-perfect CVSS
            elif cvss >= 9.0:
                weighted_sum += 3.0

        # Normalise: assume 100 weighted points = score of 80, then cap at 100
        score = min(100.0, (weighted_sum / 100.0) * 80.0)

        # Apply a floor based on critical count
        crit_count = counts.get("CRITICAL", 0)
        if crit_count >= 3:
            score = max(score, 75.0)
        elif crit_count >= 1:
            score = max(score, 50.0)

        return round(score, 1)

    def _score_compliance(self, compliance_data: dict) -> float:
        """Score 0-100 based on compliance gaps (inverse of compliance %).

        Lower compliance percentage results in a higher risk score.
        """
        frameworks = compliance_data.get("frameworks", {})
        if not frameworks:
            return 0.0

        scores: List[float] = []
        for fw_data in frameworks.values():
            compliance_pct = fw_data.get("score", 100.0)
            # Invert: 100% compliance = 0 risk, 0% compliance = 100 risk
            risk_score = 100.0 - compliance_pct
            scores.append(risk_score)

        avg_risk = sum(scores) / len(scores) if scores else 0.0

        # Penalty for critical gaps
        critical_gaps = compliance_data.get("critical_gaps", [])
        gap_penalty = len(critical_gaps) * 3.0
        avg_risk = min(100.0, avg_risk + gap_penalty)

        return round(avg_risk, 1)

    def _score_threats(self, threat_data: dict) -> float:
        """Score 0-100 based on threat intelligence indicators."""
        if not threat_data or threat_data.get("threat_level", "UNKNOWN") == "UNKNOWN":
            return 0.0

        # Base score from threat level
        level_scores = {
            "CRITICAL": 85.0,
            "HIGH": 65.0,
            "MODERATE": 45.0,
            "LOW": 20.0,
            "MINIMAL": 5.0,
        }
        threat_level = threat_data.get("threat_level", "LOW").upper()
        base = level_scores.get(threat_level, 30.0)

        # IOC matches add to score
        ioc_matches = threat_data.get("ioc_matches", 0)
        ioc_bonus = min(15.0, ioc_matches * 3.0)

        # Actor matches add significantly
        actor_count = len(threat_data.get("matched_actors", []))
        actor_bonus = min(15.0, actor_count * 7.0)

        # Active campaigns
        campaigns = threat_data.get("active_campaigns", 0)
        campaign_bonus = min(10.0, campaigns * 5.0)

        # High confidence IOCs
        hi_conf = threat_data.get("high_confidence_iocs", 0)
        hi_conf_bonus = min(10.0, hi_conf * 4.0)

        total = base + ioc_bonus + actor_bonus + campaign_bonus + hi_conf_bonus
        return round(min(100.0, total), 1)

    def _score_exposure(self, recon_data: dict) -> float:
        """Score 0-100 based on attack surface exposure."""
        ports = recon_data.get("total_ports_open", 0)
        services = recon_data.get("exposed_services", [])
        hvts = recon_data.get("high_value_targets", 0)

        # Port count contribution (logarithmic scaling)
        if ports <= 0:
            port_score = 0.0
        else:
            port_score = min(40.0, math.log2(ports + 1) * 6.0)

        # High-risk services
        high_risk = {"rdp", "smb", "telnet", "ftp", "vnc", "mysql", "mssql", "redis"}
        risky_count = sum(1 for s in services if s.lower() in high_risk)
        service_score = min(30.0, risky_count * 10.0)

        # Standard services (less risky)
        standard_count = len(services) - risky_count
        standard_score = min(10.0, standard_count * 2.0)

        # High-value targets at risk
        hvt_score = min(20.0, hvts * 5.0)

        total = port_score + service_score + standard_score + hvt_score
        return round(min(100.0, total), 1)

    def _determine_grade(self, score: float) -> str:
        """Convert 0-100 risk score to letter grade.

        A (0-20): Excellent -- minimal risk
        B (21-40): Good -- manageable risk
        C (41-60): Fair -- moderate risk requiring attention
        D (61-80): Poor -- significant risk requiring action
        F (81-100): Failing -- critical risk requiring immediate action
        """
        for threshold, grade in self.GRADE_THRESHOLDS:
            if score <= threshold:
                return grade
        return "F"

    def _determine_trend(self, current_score: float) -> str:
        """Determine risk trend based on history.

        Compares the current score against the average of previous
        assessments stored in ``_risk_history``.
        """
        if len(self._risk_history) < 2:
            return "stable"

        # Use only the previous entries (exclude the one we just added)
        previous = self._risk_history[:-1]
        prev_scores = [entry["score"] for entry in previous]
        avg_previous = sum(prev_scores) / len(prev_scores)

        delta = current_score - avg_previous

        if delta < -5.0:
            return "improving"
        elif delta > 5.0:
            return "degrading"
        return "stable"

    def _calculate_confidence(self, data: dict) -> float:
        """Calculate confidence level (0.0-1.0) based on data completeness.

        Higher confidence when more data sources are available and
        the data within each source is more complete.
        """
        confidence = 0.0
        source_count = 0

        # Recon data confidence
        recon = data.get("recon", {})
        if recon:
            source_count += 1
            recon_conf = 0.0
            if recon.get("hosts_scanned", 0) > 0:
                recon_conf += 0.4
            if recon.get("vulnerabilities"):
                recon_conf += 0.3
            if recon.get("exposed_services"):
                recon_conf += 0.3
            confidence += recon_conf * 0.35

        # Compliance data confidence
        compliance = data.get("compliance", {})
        if compliance:
            source_count += 1
            comp_conf = 0.0
            fw_count = 0
            for key, val in compliance.items():
                if isinstance(val, dict) and "score" in val:
                    fw_count += 1
            if fw_count > 0:
                comp_conf += min(0.6, fw_count * 0.2)
            if compliance.get("critical_gaps"):
                comp_conf += 0.4
            confidence += comp_conf * 0.30

        # Threat intel confidence
        threat = data.get("threat_intel", {})
        if threat:
            source_count += 1
            threat_conf = 0.0
            if threat.get("threat_level", "UNKNOWN") != "UNKNOWN":
                threat_conf += 0.4
            if threat.get("ioc_matches", 0) > 0:
                threat_conf += 0.3
            if threat.get("matched_actors"):
                threat_conf += 0.3
            confidence += threat_conf * 0.25

        # Bonus for multi-source coverage
        if source_count >= 3:
            confidence += 0.10
        elif source_count >= 2:
            confidence += 0.05

        return round(min(1.0, confidence), 2)

    # =====================================================================
    #  Recommendation Engine
    # =====================================================================

    def _generate_recommendations(self, data: dict, risk_score: dict) -> list:
        """Generate prioritized, actionable recommendations.

        Based on the biggest risk contributors, each recommendation
        includes title, description, priority, effort, and expected impact.
        """
        recommendations: List[Dict[str, Any]] = []
        recon = self._extract_recon_data(data)
        compliance = self._extract_compliance_data(data)
        threat = self._extract_threat_data(data)
        category_scores = risk_score.get("category_scores", {})

        # -- Vulnerability recommendations -----------------------------------
        vuln_score = category_scores.get("vulnerability", 0)
        crit_vulns = recon.get("vulnerabilities", {}).get("CRITICAL", 0)

        if crit_vulns > 0:
            recommendations.append({
                "title": "Patch Critical Vulnerabilities Immediately",
                "description": (
                    "{} critical vulnerabilities detected. Apply vendor patches "
                    "or implement compensating controls within 24-48 hours. "
                    "Focus on CVEs with CVSS >= 9.0 first."
                ).format(crit_vulns),
                "priority": "CRITICAL",
                "effort": "HIGH",
                "expected_impact": "Reduce vulnerability risk score by 30-50%",
                "timeline": "24-48 hours",
            })

        if vuln_score > 40:
            recommendations.append({
                "title": "Establish Vulnerability Management Programme",
                "description": (
                    "Implement regular vulnerability scanning with automated "
                    "patch management. Define SLAs: Critical = 48h, High = 7d, "
                    "Medium = 30d, Low = 90d."
                ),
                "priority": "HIGH",
                "effort": "MEDIUM",
                "expected_impact": "Sustained 40% reduction in vulnerability risk",
                "timeline": "2-4 weeks",
            })

        # -- Exposure recommendations ----------------------------------------
        exposure_score = category_scores.get("exposure", 0)
        exposed_svc = recon.get("exposed_services", [])
        risky = [s for s in exposed_svc if s in ("rdp", "smb", "telnet", "ftp")]

        if risky:
            svc_str = ", ".join(risky)
            recommendations.append({
                "title": "Restrict High-Risk Network Services",
                "description": (
                    "Services ({}) are exposed and present significant attack "
                    "surface. Implement firewall rules, network segmentation, "
                    "and VPN requirements for remote access."
                ).format(svc_str),
                "priority": "HIGH",
                "effort": "MEDIUM",
                "expected_impact": "Reduce exposure risk score by 40-60%",
                "timeline": "1-2 weeks",
            })

        if exposure_score > 50:
            recommendations.append({
                "title": "Conduct Attack Surface Reduction",
                "description": (
                    "Overall exposure score is elevated. Perform service audit, "
                    "disable unnecessary ports, implement zero-trust network "
                    "architecture principles."
                ),
                "priority": "MEDIUM",
                "effort": "HIGH",
                "expected_impact": "Sustained reduction in attack surface",
                "timeline": "4-8 weeks",
            })

        # -- Compliance recommendations --------------------------------------
        compliance_score = category_scores.get("compliance", 0)
        critical_gaps = compliance.get("critical_gaps", [])

        if critical_gaps:
            gap_count = len(critical_gaps)
            recommendations.append({
                "title": "Address Critical Compliance Gaps",
                "description": (
                    "{} critical compliance control gaps identified. "
                    "Prioritize MFA implementation, patch management, and "
                    "access control improvements."
                ).format(gap_count),
                "priority": "HIGH",
                "effort": "MEDIUM",
                "expected_impact": "Improve compliance scores by 15-25%",
                "timeline": "2-4 weeks",
            })

        if compliance_score > 30:
            recommendations.append({
                "title": "Implement Continuous Compliance Monitoring",
                "description": (
                    "Deploy automated compliance monitoring tools to track "
                    "control effectiveness in real time. Establish quarterly "
                    "compliance review cadence."
                ),
                "priority": "MEDIUM",
                "effort": "MEDIUM",
                "expected_impact": "Proactive gap identification; 20% improvement",
                "timeline": "4-6 weeks",
            })

        # -- Threat recommendations ------------------------------------------
        threat_score = category_scores.get("threat", 0)
        actors = threat.get("matched_actors", [])
        ioc_count = threat.get("ioc_matches", 0)

        if actors:
            actors_str = ", ".join(actors)
            recommendations.append({
                "title": "Implement Threat Actor Countermeasures",
                "description": (
                    "Activity from {} correlated with environment. Deploy "
                    "targeted detection rules, review IOCs, and conduct "
                    "threat hunting exercises focused on known TTPs."
                ).format(actors_str),
                "priority": "CRITICAL",
                "effort": "HIGH",
                "expected_impact": "Enhanced detection capability; reduced dwell time",
                "timeline": "1-2 weeks",
            })

        if ioc_count > 0:
            recommendations.append({
                "title": "Investigate Indicator of Compromise Matches",
                "description": (
                    "{} IOC matches require investigation. Validate matches, "
                    "determine if compromise occurred, and initiate incident "
                    "response procedures if confirmed."
                ).format(ioc_count),
                "priority": "CRITICAL",
                "effort": "HIGH",
                "expected_impact": "Early breach detection; reduced damage scope",
                "timeline": "Immediate",
            })

        if threat_score > 50:
            recommendations.append({
                "title": "Enhance Threat Intelligence Integration",
                "description": (
                    "Integrate threat intelligence feeds into SIEM and EDR "
                    "platforms. Automate IOC ingestion and establish threat "
                    "intelligence sharing with sector ISACs."
                ),
                "priority": "MEDIUM",
                "effort": "MEDIUM",
                "expected_impact": "Improved threat visibility and response time",
                "timeline": "4-6 weeks",
            })

        # -- General recommendations if score is high -----------------------
        overall = risk_score.get("overall_score", 0)
        if overall > 60:
            recommendations.append({
                "title": "Engage Executive Sponsorship for Security Programme",
                "description": (
                    "Overall risk score of {:.0f}/100 (Grade {}) requires "
                    "executive attention. Present risk findings to leadership "
                    "and secure budget for remediation."
                ).format(overall, risk_score.get("grade", "?")),
                "priority": "HIGH",
                "effort": "LOW",
                "expected_impact": "Organisational alignment on security priorities",
                "timeline": "1 week",
            })

        # Sort by priority
        priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        recommendations.sort(key=lambda r: priority_order.get(r.get("priority", "LOW"), 4))

        return recommendations

    def _estimate_remediation_effort(self, risks: list) -> dict:
        """Estimate total remediation effort from the prioritized risk list.

        Returns total hours, critical path items, and quick wins.
        """
        total_hours = 0.0
        critical_items: List[str] = []
        quick_wins: List[str] = []

        for risk in risks:
            effort_str = risk.get("estimated_effort", "0 hours")
            # Parse hours from string like "4 hours" or "16 hours"
            parts = effort_str.split()
            try:
                hours = float(parts[0])
            except (ValueError, IndexError):
                hours = 4.0  # default
            total_hours += hours

            severity = risk.get("severity", "MEDIUM")
            title = risk.get("title", "Unknown risk")

            if severity in ("CRITICAL", "HIGH") and hours >= 8:
                critical_items.append(title)
            elif hours <= 4 and severity in ("MEDIUM", "LOW"):
                quick_wins.append(title)

        # Calculate FTE-days (8 hours per day)
        fte_days = total_hours / 8.0

        return {
            "total_hours": round(total_hours, 1),
            "fte_days": round(fte_days, 1),
            "critical_path_items": critical_items[:5],
            "quick_wins": quick_wins[:5],
            "estimated_team_size": max(1, int(math.ceil(fte_days / 10))),
            "estimated_duration_weeks": max(1, int(math.ceil(fte_days / 5))),
        }

    # =====================================================================
    #  Supplementary Analysis Helpers
    # =====================================================================

    def _assess_threat_landscape(self, threat_data: dict) -> str:
        """Generate a textual assessment of the threat landscape."""
        level = threat_data.get("threat_level", "UNKNOWN").upper()
        actors = threat_data.get("matched_actors", [])
        iocs = threat_data.get("ioc_matches", 0)
        campaigns = threat_data.get("active_campaigns", 0)

        if level == "UNKNOWN" and not actors and iocs == 0:
            return "Insufficient threat intelligence data for assessment."

        parts: List[str] = []
        parts.append("Threat level assessed as {}.".format(level))

        if actors:
            actors_str = ", ".join(actors)
            parts.append(
                "Threat actor activity from {} has been correlated with the environment.".format(actors_str)
            )

        if iocs > 0:
            parts.append(
                "{} indicators of compromise matched against known threat feeds.".format(iocs)
            )

        if campaigns > 0:
            parts.append(
                "{} active threat campaigns are targeting organisations in this sector.".format(campaigns)
            )

        return " ".join(parts)

    def _average_compliance_score(self, compliance_data: dict) -> float:
        """Calculate average compliance score across all frameworks."""
        frameworks = compliance_data.get("frameworks", {})
        if not frameworks:
            return 0.0

        scores = [fw.get("score", 0.0) for fw in frameworks.values()]
        return round(sum(scores) / len(scores), 1) if scores else 0.0

    def _determine_next_steps(
        self, score_result: dict, prioritized: list, effort: dict
    ) -> list:
        """Determine prioritized next actions for the organisation."""
        steps: List[str] = []
        grade = score_result.get("grade", "C")

        if grade in ("D", "F"):
            steps.append("IMMEDIATE: Convene security incident review board to address critical findings")
            steps.append("24-48 HOURS: Begin emergency patching of critical vulnerabilities")
        elif grade == "C":
            steps.append("THIS WEEK: Schedule remediation sprint for top-priority risks")

        critical_count = sum(1 for r in prioritized if r.get("severity") == "CRITICAL")
        if critical_count > 0:
            steps.append(
                "PRIORITY: Address {} critical-severity risks before next assessment".format(critical_count)
            )

        quick_wins = effort.get("quick_wins", [])
        if quick_wins:
            steps.append(
                "QUICK WINS: Resolve {} low-effort items for immediate risk reduction".format(len(quick_wins))
            )

        steps.append("ONGOING: Schedule follow-up risk assessment in 30 days to measure progress")
        steps.append("GOVERNANCE: Present executive summary to leadership within 1 week")

        return steps[:6]

    # =====================================================================
    #  Formatting Helpers (for text output in messages)
    # =====================================================================

    def _format_risk_score_text(self, score: dict) -> str:
        """Format risk score result as readable text."""
        lines: List[str] = []
        lines.append("=== Risk Score Assessment ===")
        lines.append("Overall Score: {}/100 (Grade: {})".format(
            score["overall_score"], score["grade"]
        ))
        lines.append("Trend: {} | Confidence: {:.0%}".format(
            score["trend"], score["confidence"]
        ))
        lines.append("")
        lines.append("Category Breakdown:")
        cats = score.get("category_scores", {})
        for cat, val in cats.items():
            weight = score.get("category_weights", {}).get(cat, 0)
            bar_len = int(val / 5)
            bar = "#" * bar_len + "." * (20 - bar_len)
            lines.append("  {:<14s} [{:s}] {:5.1f}/100 (weight: {:.0%})".format(
                cat.capitalize(), bar, val, weight
            ))
        return "\n".join(lines)

    def _format_prioritized_text(self, risks: list) -> str:
        """Format prioritized risks as readable text."""
        lines: List[str] = []
        lines.append("=== Prioritized Risk List ===")
        lines.append("{:<5s} {:<10s} {:<10s} {:<8s} {}".format(
            "Rank", "Category", "Severity", "Rating", "Title"
        ))
        lines.append("-" * 70)
        for risk in risks[:15]:
            lines.append("{:<5d} {:<10s} {:<10s} {:<8.1f} {}".format(
                risk["rank"],
                risk["category"][:10],
                risk["severity"][:10],
                risk["risk_rating"],
                risk["title"][:60],
            ))
        total = len(risks)
        if total > 15:
            lines.append("... and {} more risks".format(total - 15))
        return "\n".join(lines)

    def _format_executive_text(self, summary: dict) -> str:
        """Format executive summary as readable text."""
        lines: List[str] = []
        lines.append("=" * 60)
        lines.append("  {}".format(summary["title"]))
        lines.append("  Date: {}".format(summary["date"]))
        lines.append("=" * 60)
        lines.append("")
        lines.append("Risk Score: {}/100 (Grade: {}) | Trend: {}".format(
            summary["risk_score"], summary["risk_grade"], summary["risk_trend"]
        ))
        lines.append("")
        lines.append("KEY FINDINGS:")
        for i, finding in enumerate(summary.get("key_findings", []), 1):
            lines.append("  {}. {}".format(i, finding))
        lines.append("")
        lines.append("TOP RECOMMENDATIONS:")
        for i, rec in enumerate(summary.get("top_recommendations", []), 1):
            lines.append("  {}. [{}] {}".format(i, rec.get("priority", "?"), rec.get("title", "")))
        lines.append("")
        lines.append("NEXT STEPS:")
        for step in summary.get("next_steps", []):
            lines.append("  - {}".format(step))
        return "\n".join(lines)


# =========================================================================
#  Self-test
# =========================================================================

if __name__ == "__main__":

    # -- Banner --------------------------------------------------------------

    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    RED = "\033[91m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

    def banner(text: str, width: int = 72) -> None:
        border = "=" * width
        print("\n{}{}{}".format(YELLOW, border, RESET))
        print("{}{}  {}{}".format(BOLD, YELLOW, text, RESET))
        print("{}{}{}".format(YELLOW, border, RESET))

    def section(text: str) -> None:
        print("\n{}--- {} ---{}".format(CYAN, text, RESET))

    def passed(name: str) -> None:
        print("{}  [PASS] {}{}".format(GREEN, name, RESET))

    def failed(name: str, reason: str) -> None:
        print("{}  [FAIL] {} -- {}{}".format(RED, name, reason, RESET))

    banner("SecureMesh -- RISK_ANALYST A2A Agent Self-Test")

    test_results: List[bool] = []

    # -- Create agent --------------------------------------------------------

    risk_analyst = RiskAnalystAgent()
    client = A2AClient(agent_instance=risk_analyst)

    print("\nAgent: {}".format(risk_analyst.card.name))
    print("Version: {}".format(risk_analyst.card.version))
    print("Skills: {}".format(", ".join(s.id for s in risk_analyst.card.skills)))

    # ========================================================================
    #  Test 1: Risk Scoring with Sample Multi-Source Data
    # ========================================================================

    banner("Test 1: Risk Scoring -- Multi-Source Data")

    sample_data = {
        "recon": {
            "hosts_scanned": 15,
            "total_ports_open": 47,
            "vulnerabilities": {
                "CRITICAL": 2,
                "HIGH": 5,
                "MEDIUM": 8,
                "LOW": 12,
            },
            "critical_vulns": [
                {"cve_id": "CVE-2024-3400", "host": "10.0.1.10", "cvss": 10.0},
                {"cve_id": "CVE-2024-21762", "host": "10.0.1.5", "cvss": 9.8},
            ],
            "exposed_services": ["ssh", "rdp", "http", "https", "smb", "dns"],
            "high_value_targets": 4,
        },
        "compliance": {
            "nist_csf": {"score": 68.0, "gaps": 8, "total": 25},
            "iso_27001": {"score": 72.0, "gaps": 7, "total": 25},
            "cmmc": {"score": 77.5, "gaps": 5, "total": 20},
            "critical_gaps": [
                {"control": "PR.AC-01", "framework": "NIST CSF", "gap": "No MFA on admin accounts"},
                {"control": "A.8.8", "framework": "ISO 27001", "gap": "Unpatched critical vulnerabilities"},
            ],
        },
        "threat_intel": {
            "threat_level": "MODERATE",
            "ioc_matches": 5,
            "matched_actors": ["APT41", "FIN7"],
            "active_campaigns": 2,
            "high_confidence_iocs": 3,
            "threat_score": 55,
        },
    }

    msg = Message.data("user", sample_data, "Calculate risk score from assessment data")
    task_result = client.send_task(msg)

    if task_result.status.state == TASK_COMPLETED and task_result.artifacts:
        art_data = task_result.artifacts[0].get_data()
        if art_data and "overall_score" in art_data:
            score = art_data["overall_score"]
            grade = art_data["grade"]
            cats = art_data.get("category_scores", {})
            weights = art_data.get("category_weights", {})
            trend = art_data["trend"]
            conf = art_data["confidence"]

            section("Risk Score Results")

            # Overall score with visual bar
            bar_full = int(score / 2)
            bar_empty = 50 - bar_full
            bar_str = "#" * bar_full + "." * bar_empty
            print("  Overall Score : {}{:.1f}/100{} (Grade: {}{}{})".format(
                BOLD, score, RESET, BOLD, grade, RESET
            ))
            print("  Score Bar     : [{}]".format(bar_str))
            print("  Trend         : {}".format(trend))
            print("  Confidence    : {:.0%}".format(conf))
            print("")

            # Category breakdown table
            print("  {}{:<16s} {:>8s} {:>8s}  {:<22s}{}".format(
                BOLD, "Category", "Score", "Weight", "Visual", RESET
            ))
            print("  " + "-" * 58)
            for cat in ["vulnerability", "compliance", "threat", "exposure"]:
                val = cats.get(cat, 0.0)
                w = weights.get(cat, 0.0)
                contrib = val * w
                bar_len = int(val / 5)
                bar = "#" * bar_len + "." * (20 - bar_len)
                print("  {:<16s} {:>6.1f}   {:>5.0%}   [{}]  ({:.1f} contrib)".format(
                    cat.capitalize(), val, w, bar, contrib
                ))
            print("")
            print("  Assessment Time: {}".format(art_data.get("assessment_time", "N/A")))

            passed("Risk scoring -- score={:.1f}, grade={}".format(score, grade))
            test_results.append(True)
        else:
            failed("Risk scoring", "Missing expected fields in artifact data")
            test_results.append(False)
    else:
        state = task_result.status.state
        failed("Risk scoring", "Task state: {}".format(state))
        test_results.append(False)

    # ========================================================================
    #  Test 2: Risk Prioritization
    # ========================================================================

    banner("Test 2: Risk Prioritization")

    msg2 = Message.data("user", sample_data, "Prioritize our top risks")
    task2 = client.send_task(msg2)

    if task2.status.state == TASK_COMPLETED and task2.artifacts:
        art2 = task2.artifacts[0].get_data()
        risks = art2.get("prioritized_risks", []) if art2 else []

        if risks:
            section("Prioritized Risk List (Top 10)")
            print("")
            header = "  {:<5s} {:<12s} {:<10s} {:<8s} {:<8s} {}".format(
                "Rank", "Category", "Severity", "Rating", "Impact", "Title"
            )
            print("{}{}{}".format(BOLD, header, RESET))
            print("  " + "-" * 90)

            for risk in risks[:10]:
                sev = risk["severity"]
                if sev == "CRITICAL":
                    sev_color = RED
                elif sev == "HIGH":
                    sev_color = YELLOW
                else:
                    sev_color = RESET

                title = risk["title"]
                if len(title) > 50:
                    title = title[:47] + "..."
                print("  {:<5d} {:<12s} {}{:<10s}{} {:<8.1f} {:<8s} {}".format(
                    risk["rank"],
                    risk["category"][:12],
                    sev_color, sev[:10], RESET,
                    risk["risk_rating"],
                    risk.get("business_impact", "?")[:8],
                    title,
                ))

            total_risks = len(risks)
            if total_risks > 10:
                print("  ... and {} more risks".format(total_risks - 10))
            print("")
            print("  Total risks identified: {}".format(total_risks))

            # Show remediation detail for top risk
            top = risks[0]
            section("Top Risk Detail")
            print("  Title      : {}".format(top["title"]))
            print("  Category   : {}".format(top["category"]))
            print("  Severity   : {}".format(top["severity"]))
            print("  Rating     : {:.1f}/10".format(top["risk_rating"]))
            print("  Impact     : {}".format(top.get("business_impact", "N/A")))
            print("  Likelihood : {}".format(top.get("likelihood", "N/A")))
            print("  Remediation: {}".format(top.get("remediation", "N/A")))
            print("  Effort     : {}".format(top.get("estimated_effort", "N/A")))

            passed("Risk prioritization -- {} risks ranked".format(total_risks))
            test_results.append(True)
        else:
            failed("Risk prioritization", "No risks returned")
            test_results.append(False)
    else:
        state = task2.status.state
        failed("Risk prioritization", "Task state: {}".format(state))
        test_results.append(False)

    # ========================================================================
    #  Test 3: Executive Summary Generation
    # ========================================================================

    banner("Test 3: Executive Summary Generation")

    msg3 = Message.data("user", sample_data, "Generate executive risk summary")
    task3 = client.send_task(msg3)

    if task3.status.state == TASK_COMPLETED and task3.artifacts:
        art3 = task3.artifacts[0].get_data()
        if art3 and "title" in art3:
            section("Executive Summary")
            print("")
            title_line = "  {}".format(art3["title"])
            print("{}{}{}{}".format(BOLD, CYAN, title_line, RESET))
            print("  Date: {} | Confidence: {:.0%}".format(
                art3["date"], art3.get("confidence", 0)
            ))
            print("")
            print("  {}Risk Score: {}/100 (Grade: {}) | Trend: {}{}".format(
                BOLD, art3["risk_score"], art3["risk_grade"], art3["risk_trend"], RESET
            ))

            # Category breakdown
            print("")
            cats = art3.get("category_breakdown", {})
            if cats:
                print("  Category Breakdown:")
                for cat, val in cats.items():
                    bar_len = int(val / 5)
                    bar = "#" * bar_len + "." * (20 - bar_len)
                    print("    {:<14s} [{}] {:.1f}".format(cat.capitalize(), bar, val))

            # Key findings
            print("")
            findings = art3.get("key_findings", [])
            print("  {}KEY FINDINGS:{}".format(BOLD, RESET))
            for i, finding in enumerate(findings, 1):
                print("    {}. {}".format(i, finding))

            # Compliance posture
            print("")
            cp = art3.get("compliance_posture", {})
            if cp:
                print("  {}COMPLIANCE POSTURE:{}".format(BOLD, RESET))
                print("    {:<16s} {:>8s} {:>6s} {:>8s}".format(
                    "Framework", "Score", "Gaps", "Controls"
                ))
                print("    " + "-" * 42)
                for fw, fw_d in cp.items():
                    score_pct = fw_d.get("score", 0)
                    gaps = fw_d.get("gaps", 0)
                    total = fw_d.get("total_controls", 0)
                    print("    {:<16s} {:>6.1f}% {:>6d} {:>8d}".format(
                        fw[:16], score_pct, gaps, total
                    ))

            # Threat landscape
            print("")
            tl = art3.get("threat_landscape", {})
            if tl:
                print("  {}THREAT LANDSCAPE:{}".format(BOLD, RESET))
                print("    Level          : {}".format(tl.get("threat_level", "N/A")))
                actors_list = tl.get("active_threat_actors", [])
                actors_display = ", ".join(actors_list) if actors_list else "None"
                print("    Active Actors  : {}".format(actors_display))
                print("    IOC Matches    : {}".format(tl.get("ioc_matches", 0)))
                print("    Active Campaigns: {}".format(tl.get("active_campaigns", 0)))
                assess = tl.get("assessment", "")
                if assess:
                    # Wrap long assessment text
                    words = assess.split()
                    line = "    Assessment     : "
                    cur_len = len(line)
                    for word in words:
                        if cur_len + len(word) + 1 > 75:
                            print(line)
                            line = "                     " + word
                            cur_len = len(line)
                        else:
                            if cur_len == len("    Assessment     : "):
                                line += word
                            else:
                                line += " " + word
                            cur_len += len(word) + 1
                    if line.strip():
                        print(line)

            # Top recommendations
            print("")
            recs = art3.get("top_recommendations", [])
            if recs:
                print("  {}TOP RECOMMENDATIONS:{}".format(BOLD, RESET))
                for i, rec in enumerate(recs[:5], 1):
                    prio = rec.get("priority", "?")
                    if prio == "CRITICAL":
                        prio_color = RED
                    elif prio == "HIGH":
                        prio_color = YELLOW
                    else:
                        prio_color = RESET
                    print("    {}. {}[{}]{} {}".format(
                        i, prio_color, prio, RESET, rec.get("title", "")
                    ))
                    desc = rec.get("description", "")
                    if desc:
                        # Truncate long descriptions
                        if len(desc) > 80:
                            desc = desc[:77] + "..."
                        print("       {}".format(desc))
                    timeline = rec.get("timeline", "")
                    if timeline:
                        print("       Timeline: {}".format(timeline))

            # Metrics
            print("")
            metrics = art3.get("metrics", {})
            if metrics:
                print("  {}METRICS:{}".format(BOLD, RESET))
                print("    {:<28s} {:>10}".format("Total Vulnerabilities:", metrics.get("total_vulnerabilities", 0)))
                print("    {:<28s} {:>10}".format("Critical Vulnerabilities:", metrics.get("critical_vulnerabilities", 0)))
                print("    {:<28s} {:>10}".format("High Vulnerabilities:", metrics.get("high_vulnerabilities", 0)))
                print("    {:<28s} {:>8.1f}%".format("Avg Compliance Score:", metrics.get("compliance_score", 0)))
                print("    {:<28s} {:>10}".format("Threat Level:", metrics.get("threat_level", "N/A")))
                print("    {:<28s} {:>10}".format("Assets at Risk:", metrics.get("assets_at_risk", 0)))
                print("    {:<28s} {:>10}".format("Hosts Scanned:", metrics.get("hosts_scanned", 0)))
                print("    {:<28s} {:>10}".format("Open Ports:", metrics.get("open_ports", 0)))

            # Remediation effort
            print("")
            effort = art3.get("remediation_effort", {})
            if effort:
                print("  {}REMEDIATION EFFORT:{}".format(BOLD, RESET))
                print("    Total Hours    : {:.0f}".format(effort.get("total_hours", 0)))
                print("    FTE-Days       : {:.0f}".format(effort.get("fte_days", 0)))
                print("    Team Size (est): {}".format(effort.get("estimated_team_size", 0)))
                print("    Duration (est) : {} weeks".format(effort.get("estimated_duration_weeks", 0)))
                qw = effort.get("quick_wins", [])
                if qw:
                    print("    Quick Wins     :")
                    for w in qw[:3]:
                        if len(w) > 65:
                            w = w[:62] + "..."
                        print("      - {}".format(w))

            # Next steps
            print("")
            ns = art3.get("next_steps", [])
            if ns:
                print("  {}NEXT STEPS:{}".format(BOLD, RESET))
                for step in ns:
                    print("    - {}".format(step))

            passed("Executive summary generated successfully")
            test_results.append(True)
        else:
            failed("Executive summary", "Missing expected fields")
            test_results.append(False)
    else:
        state = task3.status.state
        failed("Executive summary", "Task state: {}".format(state))
        test_results.append(False)

    # ========================================================================
    #  Test 4: Edge Case -- Minimal Data (Only Recon)
    # ========================================================================

    banner("Test 4: Edge Case -- Minimal Data (Recon Only)")

    minimal_data = {
        "recon": {
            "hosts_scanned": 3,
            "total_ports_open": 8,
            "vulnerabilities": {"MEDIUM": 2, "LOW": 5},
            "critical_vulns": [],
            "exposed_services": ["http", "https", "ssh"],
            "high_value_targets": 1,
        },
    }

    msg4 = Message.data("user", minimal_data, "Calculate risk score from assessment data")
    task4 = client.send_task(msg4)

    if task4.status.state == TASK_COMPLETED and task4.artifacts:
        art4 = task4.artifacts[0].get_data()
        if art4 and "overall_score" in art4:
            score = art4["overall_score"]
            grade = art4["grade"]
            conf = art4["confidence"]
            cats = art4.get("category_scores", {})

            section("Minimal Data Risk Score")
            print("  Overall Score : {:.1f}/100 (Grade: {})".format(score, grade))
            print("  Confidence    : {:.0%} (lower due to missing data sources)".format(conf))
            print("")
            print("  Category Scores:")
            for cat, val in cats.items():
                bar_len = int(val / 5)
                bar = "#" * bar_len + "." * (20 - bar_len)
                print("    {:<14s} [{}] {:.1f}".format(cat.capitalize(), bar, val))

            # Verify graceful handling
            assert score < 50, "Score should be low with minimal data"
            assert conf < 0.5, "Confidence should be low with missing sources"
            assert cats.get("compliance", 0) == 0.0, "Compliance score should be 0 with no data"
            assert cats.get("threat", 0) == 0.0, "Threat score should be 0 with no data"

            passed("Minimal data handled gracefully -- score={:.1f}, conf={:.0%}".format(score, conf))
            test_results.append(True)
        else:
            failed("Minimal data", "Missing fields in result")
            test_results.append(False)
    else:
        state = task4.status.state
        failed("Minimal data", "Task state: {}".format(state))
        test_results.append(False)

    # ========================================================================
    #  Test 5: Edge Case -- Perfect Compliance (No Gaps)
    # ========================================================================

    banner("Test 5: Edge Case -- Perfect Compliance (No Gaps)")

    perfect_data = {
        "recon": {
            "hosts_scanned": 10,
            "total_ports_open": 12,
            "vulnerabilities": {"LOW": 3},
            "critical_vulns": [],
            "exposed_services": ["https", "dns"],
            "high_value_targets": 0,
        },
        "compliance": {
            "nist_csf": {"score": 98.0, "gaps": 0, "total": 25},
            "iso_27001": {"score": 97.0, "gaps": 0, "total": 25},
            "cmmc": {"score": 100.0, "gaps": 0, "total": 20},
            "critical_gaps": [],
        },
        "threat_intel": {
            "threat_level": "LOW",
            "ioc_matches": 0,
            "matched_actors": [],
            "active_campaigns": 0,
            "high_confidence_iocs": 0,
            "threat_score": 10,
        },
    }

    msg5 = Message.data("user", perfect_data, "Calculate risk score")
    task5 = client.send_task(msg5)

    if task5.status.state == TASK_COMPLETED and task5.artifacts:
        art5 = task5.artifacts[0].get_data()
        if art5 and "overall_score" in art5:
            score = art5["overall_score"]
            grade = art5["grade"]
            cats = art5.get("category_scores", {})

            section("Perfect Compliance Risk Score")
            print("  Overall Score : {:.1f}/100 (Grade: {})".format(score, grade))
            print("")
            print("  Category Scores:")
            for cat, val in cats.items():
                bar_len = int(val / 5)
                bar = "#" * bar_len + "." * (20 - bar_len)
                print("    {:<14s} [{}] {:.1f}".format(cat.capitalize(), bar, val))

            assert score <= 25, "Score should be low with perfect compliance and low threats"
            assert grade in ("A", "B"), "Grade should be A or B"
            assert cats.get("compliance", 0) < 10.0, "Compliance risk should be near zero"

            passed("Perfect compliance -- score={:.1f}, grade={}".format(score, grade))
            test_results.append(True)
        else:
            failed("Perfect compliance", "Missing fields")
            test_results.append(False)
    else:
        state = task5.status.state
        failed("Perfect compliance", "Task state: {}".format(state))
        test_results.append(False)

    # ========================================================================
    #  Test 6: Agent Card Verification
    # ========================================================================

    banner("Test 6: Agent Card Verification")

    card = client.get_agent_card()
    section("Agent Card Details")
    print("  Name        : {}".format(card.name))
    print("  Description : {}".format(card.description))
    print("  Version     : {}".format(card.version))
    print("  URL         : {}".format(card.url))
    print("  Streaming   : {}".format(card.capabilities.streaming))
    print("  Push Notify : {}".format(card.capabilities.push_notifications))
    print("  State Hist  : {}".format(card.capabilities.state_transition_history))
    print("")
    print("  Skills:")
    for skill in card.skills:
        print("    - {} ({})".format(skill.name, skill.id))
        print("      Tags: {}".format(", ".join(skill.tags)))
        print("      Examples: {}".format("; ".join(skill.examples)))

    card_ok = True
    if card.name != "RISK_ANALYST":
        failed("Agent card", "Name mismatch: {}".format(card.name))
        card_ok = False
    if card.version != "1.0.0":
        failed("Agent card", "Version mismatch: {}".format(card.version))
        card_ok = False
    if len(card.skills) != 3:
        failed("Agent card", "Expected 3 skills, got {}".format(len(card.skills)))
        card_ok = False
    skill_ids = {s.id for s in card.skills}
    expected_ids = {"risk-score", "risk-prioritize", "executive-summary"}
    if skill_ids != expected_ids:
        failed("Agent card", "Skill IDs mismatch: {}".format(skill_ids))
        card_ok = False

    if card_ok:
        passed("Agent card verified -- 3 skills, v1.0.0")
        test_results.append(True)
    else:
        test_results.append(False)

    # ========================================================================
    #  Summary
    # ========================================================================

    banner("Test Summary")

    total = len(test_results)
    passed_count = sum(1 for r in test_results if r)
    failed_count = total - passed_count

    test_names = [
        "Risk Scoring (multi-source)",
        "Risk Prioritization",
        "Executive Summary Generation",
        "Edge Case: Minimal Data",
        "Edge Case: Perfect Compliance",
        "Agent Card Verification",
    ]

    print("")
    for i, (name, result) in enumerate(zip(test_names, test_results), 1):
        status = "{}PASS{}".format(GREEN, RESET) if result else "{}FAIL{}".format(RED, RESET)
        print("  Test {}: {} -- [{}]".format(i, name, status))

    print("")
    if failed_count == 0:
        print("{}{}  All {} tests passed.  {}".format(BOLD, GREEN, total, RESET))
    else:
        print("{}{}  {}/{} tests passed, {} failed.  {}".format(
            BOLD, RED, passed_count, total, failed_count, RESET
        ))

    print("")
    print("{}RISK_ANALYST agent is ready for SecureMesh integration.{}".format(YELLOW, RESET))
    print("")
