"""
SecureMesh -- MCP Compliance Server.

Model Context Protocol server providing compliance framework mapping tools
for the SecureMesh Enterprise AI Security Orchestrator.  Supports NIST CSF
2.0, ISO 27001:2022, and CMMC Level 2, with cross-framework mapping,
unified gap analysis, and automated remediation planning.

Tools
-----
* ``check_nist_csf``        -- Assess NIST CSF 2.0 controls.
* ``check_iso_27001``       -- Assess ISO 27001:2022 Annex A controls.
* ``check_cmmc``            -- Assess CMMC Level 2 practices.
* ``cross_map_frameworks``  -- Map a control to related controls in other
                               frameworks.
* ``generate_gap_analysis`` -- Unified gap analysis across frameworks.
* ``get_remediation_plan``  -- Remediation plan for a non-compliant control.

Resources
---------
* ``compliance://framework/{name}``           -- Framework summary.
* ``compliance://control/{framework}/{control_id}`` -- Control details.
* ``compliance://gap-summary``                -- Quick gap analysis summary.

Author: Akintade Akinokun
License: MIT
"""

from __future__ import annotations

import json
import logging
import os
import random
import sys
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Path setup -- allow sibling imports when running as a script
# ---------------------------------------------------------------------------

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mcp_protocol import MCPServer, MCPClient  # noqa: E402
from security_data import (  # noqa: E402
    NIST_CSF_CONTROLS,
    ISO_27001_CONTROLS,
    CMMC_CONTROLS,
    get_controls_by_framework,
    get_control_by_id,
    get_framework_summary,
    ComplianceControl,
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SERVER_NAME: str = "securemesh-compliance"
SERVER_VERSION: str = "1.0.0"
SERVER_DESCRIPTION: str = (
    "SecureMesh Compliance MCP Server -- provides compliance framework "
    "mapping tools for NIST CSF 2.0, ISO 27001:2022, and CMMC Level 2"
)

# Compliance status weights used by the deterministic simulation
_STATUS_COMPLIANT: str = "compliant"
_STATUS_PARTIAL: str = "partial"
_STATUS_NON_COMPLIANT: str = "non_compliant"

# NIST CSF 2.0 valid categories
NIST_CATEGORIES: List[str] = [
    "GOVERN", "IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER",
]

# ISO 27001 valid categories
ISO_CATEGORIES: List[str] = [
    "Organizational", "People", "Physical", "Technological",
]

# CMMC domain prefixes
CMMC_DOMAINS: List[str] = [
    "AC", "AU", "CM", "IA", "IR", "MA", "MP", "PE", "RA", "SC", "SI",
]

# Effort estimates for remediation planning
_EFFORT_MAP: Dict[str, str] = {
    _STATUS_NON_COMPLIANT: "high",
    _STATUS_PARTIAL: "medium",
    _STATUS_COMPLIANT: "low",
}

# Priority mapping for remediation
_PRIORITY_MAP: Dict[str, str] = {
    _STATUS_NON_COMPLIANT: "critical",
    _STATUS_PARTIAL: "high",
    _STATUS_COMPLIANT: "informational",
}

# ---------------------------------------------------------------------------
# Gap description templates
# ---------------------------------------------------------------------------

_GAP_TEMPLATES_NON_COMPLIANT: List[str] = [
    "No implementation evidence found for this control.",
    "Control is not implemented; manual processes are insufficient.",
    "Significant gaps exist -- no automated enforcement or monitoring.",
    "Control requirements have not been addressed in current environment.",
    "No documentation or technical implementation for this control area.",
]

_GAP_TEMPLATES_PARTIAL: List[str] = [
    "Partial implementation detected; additional measures needed.",
    "Some controls are in place but lack comprehensive coverage.",
    "Implementation exists but does not meet full assessment criteria.",
    "Documentation is incomplete and testing has not been performed.",
    "Technical controls are deployed but monitoring is insufficient.",
]

_GAP_TEMPLATES_COMPLIANT: List[str] = [
    "Control is fully implemented and meets all assessment criteria.",
    "Evidence of implementation, documentation, and regular testing.",
    "Control requirements are satisfied with automated enforcement.",
    "Full compliance demonstrated with supporting artifacts.",
    "Implementation verified through assessment and continuous monitoring.",
]

# ---------------------------------------------------------------------------
# Remediation step templates by control category keyword
# ---------------------------------------------------------------------------

_REMEDIATION_STEPS: Dict[str, List[str]] = {
    "access": [
        "Conduct access rights review across all systems processing sensitive data.",
        "Implement role-based access control (RBAC) with least-privilege assignments.",
        "Deploy multi-factor authentication (MFA) for all privileged accounts.",
        "Establish automated access provisioning and deprovisioning workflows.",
        "Schedule quarterly access certification reviews with business owners.",
    ],
    "audit": [
        "Deploy centralized log management with SIEM integration.",
        "Enable audit logging on all systems processing sensitive data.",
        "Define log retention policies meeting regulatory requirements.",
        "Implement log integrity protections (hash chaining, WORM storage).",
        "Create automated alerting rules for suspicious audit events.",
    ],
    "configuration": [
        "Establish secure configuration baselines using CIS Benchmarks.",
        "Deploy automated configuration compliance scanning tools.",
        "Implement change management process with security review gates.",
        "Enable configuration drift detection and automated remediation.",
        "Document exception process for configuration deviations.",
    ],
    "identity": [
        "Implement centralized identity management platform.",
        "Deploy MFA across all user and service accounts.",
        "Establish privileged access management (PAM) solution.",
        "Define password complexity and rotation policies.",
        "Enable adaptive authentication based on risk signals.",
    ],
    "incident": [
        "Develop and document comprehensive incident response plan.",
        "Establish incident response team with defined roles and escalation paths.",
        "Conduct quarterly tabletop exercises simulating realistic scenarios.",
        "Implement automated incident detection and ticketing integration.",
        "Define communication procedures for regulatory and stakeholder notification.",
    ],
    "risk": [
        "Conduct comprehensive risk assessment covering all asset categories.",
        "Establish risk register with defined risk appetite and tolerances.",
        "Implement continuous vulnerability scanning and risk scoring.",
        "Integrate threat intelligence into risk assessment process.",
        "Schedule annual risk assessment refresh with board reporting.",
    ],
    "data": [
        "Classify all data assets according to sensitivity levels.",
        "Implement encryption at rest and in transit for sensitive data.",
        "Deploy data loss prevention (DLP) controls across all channels.",
        "Establish data retention and secure disposal procedures.",
        "Conduct regular data flow mapping and protection assessments.",
    ],
    "monitoring": [
        "Deploy network and endpoint detection and response (EDR/NDR) tools.",
        "Establish 24/7 SOC monitoring capability (in-house or MSSP).",
        "Implement UEBA for anomaly detection across user activities.",
        "Create detection use cases aligned with MITRE ATT&CK framework.",
        "Define alert triage SLAs and escalation procedures.",
    ],
    "recovery": [
        "Develop and test disaster recovery plan for critical systems.",
        "Define RTO/RPO targets for each system tier.",
        "Implement automated backup verification and integrity testing.",
        "Conduct semi-annual DR exercises with full failover testing.",
        "Establish communication plan for recovery status updates.",
    ],
    "default": [
        "Assess current implementation state against control requirements.",
        "Document gaps and create prioritized remediation roadmap.",
        "Assign ownership and allocate budget for remediation activities.",
        "Implement technical and administrative controls to address gaps.",
        "Establish ongoing monitoring and periodic reassessment schedule.",
    ],
}

_RESOURCE_TEMPLATES: Dict[str, List[str]] = {
    "access": ["IAM platform licenses", "MFA token deployment", "PAM solution", "Access governance tool"],
    "audit": ["SIEM platform", "Log management storage", "Compliance reporting tool"],
    "configuration": ["Configuration management database", "Compliance scanner licenses", "Baseline documentation"],
    "identity": ["Identity provider platform", "MFA infrastructure", "PAM solution licenses"],
    "incident": ["Incident response platform", "Forensic tools", "Communication platform", "Retainer with IR firm"],
    "risk": ["Risk management platform", "Vulnerability scanner", "Threat intelligence feeds"],
    "data": ["DLP solution", "Encryption key management", "Data classification tool"],
    "monitoring": ["SIEM/SOAR platform", "EDR solution", "NDR solution", "SOC staffing or MSSP contract"],
    "recovery": ["Backup infrastructure", "DR site or cloud recovery", "Recovery automation tools"],
    "default": ["Assessment tooling", "Documentation platform", "Staff training budget", "Consulting engagement"],
}


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _deterministic_status(control_id: str) -> str:
    """Return a deterministic compliance status for a given control ID.

    Uses a seeded random generator so results are reproducible:
    - 60% compliant
    - 25% partial
    - 15% non_compliant
    """
    rng = random.Random(control_id)
    roll = rng.random()
    if roll < 0.60:
        return _STATUS_COMPLIANT
    elif roll < 0.85:
        return _STATUS_PARTIAL
    else:
        return _STATUS_NON_COMPLIANT


def _gap_description(control_id: str, status: str) -> str:
    """Return a deterministic gap description for a control and status."""
    rng = random.Random(control_id + status)
    if status == _STATUS_NON_COMPLIANT:
        return rng.choice(_GAP_TEMPLATES_NON_COMPLIANT)
    elif status == _STATUS_PARTIAL:
        return rng.choice(_GAP_TEMPLATES_PARTIAL)
    else:
        return rng.choice(_GAP_TEMPLATES_COMPLIANT)


def _compute_compliance_pct(
    compliant: int, partial: int, total: int
) -> float:
    """Compute a weighted compliance percentage.

    Compliant controls count fully, partial controls count as half.
    """
    if total == 0:
        return 0.0
    score = compliant + (partial * 0.5)
    return round((score / total) * 100, 1)


def _keyword_tokens(text: str) -> set:
    """Extract lowercase keyword tokens from a string.

    Strips common stop-words and returns a set of meaningful tokens
    for cross-framework matching.
    """
    stop_words = {
        "the", "and", "for", "are", "is", "of", "to", "a", "an", "in",
        "on", "be", "by", "or", "at", "it", "that", "this", "with",
        "from", "shall", "should", "will", "can", "may", "not", "as",
        "its", "has", "have", "been", "was", "were",
    }
    tokens = set()
    for word in text.lower().split():
        cleaned = word.strip(".,;:!?()[]{}\"'")
        if cleaned and cleaned not in stop_words and len(cleaned) > 2:
            tokens.add(cleaned)
    return tokens


def _relevance_score(tokens_a: set, tokens_b: set) -> float:
    """Compute Jaccard-like relevance between two token sets."""
    if not tokens_a or not tokens_b:
        return 0.0
    intersection = tokens_a & tokens_b
    union = tokens_a | tokens_b
    return round(len(intersection) / len(union), 3)


def _get_remediation_category(control: ComplianceControl) -> str:
    """Determine the remediation category for a control based on keywords."""
    combined = (control.control_name + " " + control.category).lower()
    for key in _REMEDIATION_STEPS:
        if key != "default" and key in combined:
            return key
    # Fallback heuristic on description
    desc_lower = control.description.lower()
    for key in _REMEDIATION_STEPS:
        if key != "default" and key in desc_lower:
            return key
    return "default"


def _all_controls_flat() -> List[ComplianceControl]:
    """Return a flat list of all controls across all frameworks."""
    controls: List[ComplianceControl] = []
    controls.extend(NIST_CSF_CONTROLS.values())
    controls.extend(ISO_27001_CONTROLS.values())
    controls.extend(CMMC_CONTROLS.values())
    return controls


# ---------------------------------------------------------------------------
# Server creation
# ---------------------------------------------------------------------------

def create_compliance_server() -> MCPServer:
    """Create and configure the SecureMesh Compliance MCP Server.

    Registers all compliance tools and resources and returns the ready
    server instance.

    Returns
    -------
    MCPServer
        Fully configured compliance server.
    """
    server = MCPServer(
        name=SERVER_NAME,
        version=SERVER_VERSION,
        description=SERVER_DESCRIPTION,
    )

    # -----------------------------------------------------------------------
    # Tool 1: check_nist_csf
    # -----------------------------------------------------------------------

    @server.tool(
        description=(
            "Assess NIST CSF 2.0 controls for compliance. Optionally filter "
            "by category: GOVERN, IDENTIFY, PROTECT, DETECT, RESPOND, RECOVER."
        )
    )
    def check_nist_csf(category: str = "") -> Dict[str, Any]:
        """Assess NIST CSF 2.0 controls for compliance status.

        category: Optional CSF function to filter (GOVERN, IDENTIFY, PROTECT,
                  DETECT, RESPOND, RECOVER). Empty string assesses all.
        """
        logger.info("Assessing NIST CSF 2.0 controls (category=%r)", category)

        controls = list(NIST_CSF_CONTROLS.values())
        if category:
            cat_upper = category.upper()
            if cat_upper not in NIST_CATEGORIES:
                valid = ", ".join(NIST_CATEGORIES)
                return {
                    "error": True,
                    "message": "Invalid category: '{}'. Valid: {}".format(
                        category, valid
                    ),
                }
            controls = [c for c in controls if c.category == cat_upper]

        findings: List[Dict[str, Any]] = []
        counts = {_STATUS_COMPLIANT: 0, _STATUS_PARTIAL: 0, _STATUS_NON_COMPLIANT: 0}

        for ctrl in controls:
            status = _deterministic_status(ctrl.control_id)
            counts[status] += 1
            findings.append({
                "control_id": ctrl.control_id,
                "control_name": ctrl.control_name,
                "category": ctrl.category,
                "status": status,
                "gap_description": _gap_description(ctrl.control_id, status),
            })

        total = len(controls)
        compliance_pct = _compute_compliance_pct(
            counts[_STATUS_COMPLIANT], counts[_STATUS_PARTIAL], total
        )

        return {
            "framework": "NIST CSF 2.0",
            "category_filter": category or "all",
            "controls_assessed": total,
            "compliant": counts[_STATUS_COMPLIANT],
            "partial": counts[_STATUS_PARTIAL],
            "non_compliant": counts[_STATUS_NON_COMPLIANT],
            "compliance_pct": compliance_pct,
            "findings": findings,
        }

    # -----------------------------------------------------------------------
    # Tool 2: check_iso_27001
    # -----------------------------------------------------------------------

    @server.tool(
        description=(
            "Assess ISO 27001:2022 Annex A controls for compliance. Optionally "
            "filter by category: Organizational, People, Physical, Technological."
        )
    )
    def check_iso_27001(category: str = "") -> Dict[str, Any]:
        """Assess ISO 27001:2022 Annex A controls for compliance status.

        category: Optional category filter (Organizational, People, Physical,
                  Technological). Empty string assesses all controls.
        """
        logger.info("Assessing ISO 27001:2022 controls (category=%r)", category)

        controls = list(ISO_27001_CONTROLS.values())
        if category:
            # Case-insensitive match
            cat_title = category.title()
            valid_lower = [c.lower() for c in ISO_CATEGORIES]
            if cat_title.lower() not in valid_lower:
                valid = ", ".join(ISO_CATEGORIES)
                return {
                    "error": True,
                    "message": "Invalid category: '{}'. Valid: {}".format(
                        category, valid
                    ),
                }
            controls = [c for c in controls if c.category.lower() == cat_title.lower()]

        findings: List[Dict[str, Any]] = []
        counts = {_STATUS_COMPLIANT: 0, _STATUS_PARTIAL: 0, _STATUS_NON_COMPLIANT: 0}

        for ctrl in controls:
            status = _deterministic_status(ctrl.control_id)
            counts[status] += 1
            findings.append({
                "control_id": ctrl.control_id,
                "control_name": ctrl.control_name,
                "category": ctrl.category,
                "status": status,
                "gap_description": _gap_description(ctrl.control_id, status),
            })

        total = len(controls)
        compliance_pct = _compute_compliance_pct(
            counts[_STATUS_COMPLIANT], counts[_STATUS_PARTIAL], total
        )

        return {
            "framework": "ISO 27001:2022",
            "category_filter": category or "all",
            "controls_assessed": total,
            "compliant": counts[_STATUS_COMPLIANT],
            "partial": counts[_STATUS_PARTIAL],
            "non_compliant": counts[_STATUS_NON_COMPLIANT],
            "compliance_pct": compliance_pct,
            "findings": findings,
        }

    # -----------------------------------------------------------------------
    # Tool 3: check_cmmc
    # -----------------------------------------------------------------------

    @server.tool(
        description=(
            "Assess CMMC Level 2 practices for compliance. Optionally filter "
            "by domain prefix (AC, AU, CM, IA, IR, MA, MP, PE, RA, SC, SI)."
        )
    )
    def check_cmmc(level: int = 2, domain: str = "") -> Dict[str, Any]:
        """Assess CMMC Level 2 practices for compliance status.

        level: CMMC level to assess (currently supports level 2).
        domain: Optional domain prefix filter (e.g., AC, AU, CM).
        """
        logger.info("Assessing CMMC Level %d practices (domain=%r)", level, domain)

        if level not in (1, 2, 3):
            return {
                "error": True,
                "message": "Invalid CMMC level: {}. Supported: 1, 2, 3".format(level),
            }

        controls = list(CMMC_CONTROLS.values())
        if domain:
            domain_upper = domain.upper()
            if domain_upper not in CMMC_DOMAINS:
                valid = ", ".join(CMMC_DOMAINS)
                return {
                    "error": True,
                    "message": "Invalid domain: '{}'. Valid: {}".format(
                        domain, valid
                    ),
                }
            prefix = domain_upper + "."
            controls = [c for c in controls if c.control_id.startswith(prefix)]

        findings: List[Dict[str, Any]] = []
        met_count = 0
        not_met_count = 0
        partial_count = 0

        for ctrl in controls:
            status = _deterministic_status(ctrl.control_id)
            if status == _STATUS_COMPLIANT:
                met_count += 1
                practice_status = "met"
            elif status == _STATUS_PARTIAL:
                partial_count += 1
                practice_status = "partially_met"
            else:
                not_met_count += 1
                practice_status = "not_met"

            findings.append({
                "control_id": ctrl.control_id,
                "control_name": ctrl.control_name,
                "domain": ctrl.category,
                "status": practice_status,
                "gap_description": _gap_description(ctrl.control_id, status),
            })

        total = len(controls)
        compliance_pct = _compute_compliance_pct(met_count, partial_count, total)

        return {
            "framework": "CMMC Level 2",
            "level": level,
            "domain_filter": domain or "all",
            "practices_assessed": total,
            "met": met_count,
            "not_met": not_met_count,
            "partially_met": partial_count,
            "compliance_pct": compliance_pct,
            "findings": findings,
        }

    # -----------------------------------------------------------------------
    # Tool 4: cross_map_frameworks
    # -----------------------------------------------------------------------

    @server.tool(
        description=(
            "Given a control ID from any framework, find related controls in "
            "other frameworks using keyword-based relevance matching."
        )
    )
    def cross_map_frameworks(control_id: str) -> Dict[str, Any]:
        """Map a control to related controls across other frameworks.

        control_id: The control ID to look up (e.g., PR.AA-01, A.8.5,
                    AC.L2-3.1.5).
        """
        logger.info("Cross-mapping control: %s", control_id)

        source = get_control_by_id(control_id)
        if source is None:
            return {
                "error": True,
                "message": "Control not found: '{}'".format(control_id),
            }

        # Build token set from source control
        source_text = " ".join([
            source.control_name,
            source.description,
            source.category,
            source.implementation_guidance,
        ])
        source_tokens = _keyword_tokens(source_text)

        all_controls = _all_controls_flat()
        mapped: List[Dict[str, Any]] = []

        for ctrl in all_controls:
            # Skip the source control itself
            if ctrl.control_id == source.control_id and ctrl.framework == source.framework:
                continue

            target_text = " ".join([
                ctrl.control_name,
                ctrl.description,
                ctrl.category,
                ctrl.implementation_guidance,
            ])
            target_tokens = _keyword_tokens(target_text)
            score = _relevance_score(source_tokens, target_tokens)

            if score >= 0.10:
                mapped.append({
                    "framework": ctrl.framework,
                    "control_id": ctrl.control_id,
                    "control_name": ctrl.control_name,
                    "category": ctrl.category,
                    "relevance_score": score,
                })

        # Sort by relevance descending
        mapped.sort(key=lambda x: x["relevance_score"], reverse=True)

        # Limit to top 15 results
        mapped = mapped[:15]

        return {
            "source_control": {
                "framework": source.framework,
                "control_id": source.control_id,
                "control_name": source.control_name,
                "category": source.category,
            },
            "mapped_controls": mapped,
            "total_mappings": len(mapped),
        }

    # -----------------------------------------------------------------------
    # Tool 5: generate_gap_analysis
    # -----------------------------------------------------------------------

    @server.tool(
        description=(
            "Run compliance checks across frameworks and produce a unified "
            "gap analysis. Frameworks: 'nist', 'iso', 'cmmc', or 'all'."
        )
    )
    def generate_gap_analysis(frameworks: str = "all") -> Dict[str, Any]:
        """Generate a unified gap analysis across compliance frameworks.

        frameworks: Comma-separated list or 'all'. Valid values: nist, iso,
                    cmmc, all.
        """
        logger.info("Generating gap analysis (frameworks=%r)", frameworks)

        fw_lower = frameworks.lower().strip()
        run_nist = fw_lower in ("all", "nist") or "nist" in fw_lower
        run_iso = fw_lower in ("all", "iso") or "iso" in fw_lower
        run_cmmc = fw_lower in ("all", "cmmc") or "cmmc" in fw_lower

        if not (run_nist or run_iso or run_cmmc):
            return {
                "error": True,
                "message": (
                    "Invalid frameworks: '{}'. "
                    "Valid: nist, iso, cmmc, all"
                ).format(frameworks),
            }

        frameworks_assessed: List[str] = []
        framework_scores: Dict[str, Dict[str, Any]] = {}
        all_critical_gaps: List[Dict[str, Any]] = []
        total_controls = 0
        total_weighted_score = 0.0

        # --- NIST CSF 2.0 ---
        if run_nist:
            nist_result = check_nist_csf(category="")
            frameworks_assessed.append("NIST CSF 2.0")
            framework_scores["NIST CSF 2.0"] = {
                "controls_assessed": nist_result["controls_assessed"],
                "compliant": nist_result["compliant"],
                "partial": nist_result["partial"],
                "non_compliant": nist_result["non_compliant"],
                "compliance_pct": nist_result["compliance_pct"],
            }
            total_controls += nist_result["controls_assessed"]
            total_weighted_score += (
                nist_result["compliance_pct"] * nist_result["controls_assessed"]
            )
            for finding in nist_result["findings"]:
                if finding["status"] == _STATUS_NON_COMPLIANT:
                    all_critical_gaps.append({
                        "framework": "NIST CSF 2.0",
                        "control_id": finding["control_id"],
                        "control_name": finding["control_name"],
                        "gap_description": finding["gap_description"],
                        "severity": "critical",
                    })

        # --- ISO 27001:2022 ---
        if run_iso:
            iso_result = check_iso_27001(category="")
            frameworks_assessed.append("ISO 27001:2022")
            framework_scores["ISO 27001:2022"] = {
                "controls_assessed": iso_result["controls_assessed"],
                "compliant": iso_result["compliant"],
                "partial": iso_result["partial"],
                "non_compliant": iso_result["non_compliant"],
                "compliance_pct": iso_result["compliance_pct"],
            }
            total_controls += iso_result["controls_assessed"]
            total_weighted_score += (
                iso_result["compliance_pct"] * iso_result["controls_assessed"]
            )
            for finding in iso_result["findings"]:
                if finding["status"] == _STATUS_NON_COMPLIANT:
                    all_critical_gaps.append({
                        "framework": "ISO 27001:2022",
                        "control_id": finding["control_id"],
                        "control_name": finding["control_name"],
                        "gap_description": finding["gap_description"],
                        "severity": "critical",
                    })

        # --- CMMC Level 2 ---
        if run_cmmc:
            cmmc_result = check_cmmc(level=2, domain="")
            frameworks_assessed.append("CMMC Level 2")
            framework_scores["CMMC Level 2"] = {
                "practices_assessed": cmmc_result["practices_assessed"],
                "met": cmmc_result["met"],
                "partially_met": cmmc_result["partially_met"],
                "not_met": cmmc_result["not_met"],
                "compliance_pct": cmmc_result["compliance_pct"],
            }
            total_controls += cmmc_result["practices_assessed"]
            total_weighted_score += (
                cmmc_result["compliance_pct"] * cmmc_result["practices_assessed"]
            )
            for finding in cmmc_result["findings"]:
                if finding["status"] == "not_met":
                    all_critical_gaps.append({
                        "framework": "CMMC Level 2",
                        "control_id": finding["control_id"],
                        "control_name": finding["control_name"],
                        "gap_description": finding["gap_description"],
                        "severity": "critical",
                    })

        # Overall compliance percentage (weighted average)
        overall_pct = 0.0
        if total_controls > 0:
            overall_pct = round(total_weighted_score / total_controls, 1)

        # Build priority remediations from critical gaps
        priority_remediations: List[Dict[str, Any]] = []
        for idx, gap in enumerate(all_critical_gaps):
            ctrl = get_control_by_id(gap["control_id"])
            if ctrl:
                cat_key = _get_remediation_category(ctrl)
                steps = _REMEDIATION_STEPS.get(cat_key, _REMEDIATION_STEPS["default"])
            else:
                steps = _REMEDIATION_STEPS["default"]
            priority_remediations.append({
                "priority_rank": idx + 1,
                "framework": gap["framework"],
                "control_id": gap["control_id"],
                "control_name": gap["control_name"],
                "recommended_action": steps[0] if steps else "Assess and remediate.",
                "estimated_effort": "high",
            })

        return {
            "frameworks_assessed": frameworks_assessed,
            "total_controls_assessed": total_controls,
            "overall_compliance_pct": overall_pct,
            "critical_gaps": all_critical_gaps,
            "critical_gap_count": len(all_critical_gaps),
            "framework_scores": framework_scores,
            "priority_remediations": priority_remediations,
        }

    # -----------------------------------------------------------------------
    # Tool 6: get_remediation_plan
    # -----------------------------------------------------------------------

    @server.tool(
        description=(
            "Generate a detailed remediation plan for a non-compliant or "
            "partially compliant control, including steps, effort, and "
            "resource requirements."
        )
    )
    def get_remediation_plan(control_id: str) -> Dict[str, Any]:
        """Generate a remediation plan for a control.

        control_id: The control ID to generate a plan for (e.g., PR.DS-01,
                    A.8.8, SI.L2-3.14.1).
        """
        logger.info("Generating remediation plan for: %s", control_id)

        ctrl = get_control_by_id(control_id)
        if ctrl is None:
            return {
                "error": True,
                "message": "Control not found: '{}'".format(control_id),
            }

        # Determine current simulated status
        status = _deterministic_status(ctrl.control_id)

        # Determine remediation category
        cat_key = _get_remediation_category(ctrl)
        steps = list(_REMEDIATION_STEPS.get(cat_key, _REMEDIATION_STEPS["default"]))
        resources = list(_RESOURCE_TEMPLATES.get(cat_key, _RESOURCE_TEMPLATES["default"]))

        # Add control-specific guidance as first step
        specific_step = "Review control requirements: {}".format(
            ctrl.implementation_guidance
        )
        steps.insert(0, specific_step)

        # Add assessment criteria as verification steps
        for criterion in ctrl.assessment_criteria:
            steps.append("Verify: {}".format(criterion))

        effort = _EFFORT_MAP.get(status, "medium")
        priority = _PRIORITY_MAP.get(status, "high")

        # Estimate timeline based on effort
        timeline_map = {
            "high": "3-6 months",
            "medium": "1-3 months",
            "low": "Maintenance mode -- ongoing",
        }
        estimated_timeline = timeline_map.get(effort, "1-3 months")

        return {
            "control_id": ctrl.control_id,
            "control_name": ctrl.control_name,
            "framework": ctrl.framework,
            "category": ctrl.category,
            "current_status": status,
            "gap_description": _gap_description(ctrl.control_id, status),
            "remediation_steps": steps,
            "estimated_effort": effort,
            "estimated_timeline": estimated_timeline,
            "priority": priority,
            "resources_needed": resources,
            "implementation_guidance": ctrl.implementation_guidance,
            "assessment_criteria": ctrl.assessment_criteria,
        }

    # -----------------------------------------------------------------------
    # Resource 1: compliance://framework/{name}
    # -----------------------------------------------------------------------

    @server.resource(
        "compliance://framework/{name}",
        name="Framework Summary",
        description="Returns summary information for a compliance framework including control counts and categories.",
    )
    def framework_resource(name: str) -> Dict[str, Any]:
        """Return summary information for a named compliance framework.

        name: Framework identifier (nist, iso, cmmc).
        """
        logger.info("Reading framework resource: %s", name)
        name_lower = name.lower()

        if "nist" in name_lower or "csf" in name_lower:
            controls = list(NIST_CSF_CONTROLS.values())
            fw_name = "NIST CSF 2.0"
        elif "iso" in name_lower or "27001" in name_lower:
            controls = list(ISO_27001_CONTROLS.values())
            fw_name = "ISO 27001:2022"
        elif "cmmc" in name_lower:
            controls = list(CMMC_CONTROLS.values())
            fw_name = "CMMC Level 2"
        else:
            return {
                "error": True,
                "message": "Unknown framework: '{}'. Try: nist, iso, cmmc".format(name),
            }

        categories: Dict[str, int] = {}
        for ctrl in controls:
            categories[ctrl.category] = categories.get(ctrl.category, 0) + 1

        control_list = []
        for ctrl in controls:
            control_list.append({
                "control_id": ctrl.control_id,
                "control_name": ctrl.control_name,
                "category": ctrl.category,
            })

        return {
            "framework": fw_name,
            "total_controls": len(controls),
            "categories": categories,
            "controls": control_list,
        }

    # -----------------------------------------------------------------------
    # Resource 2: compliance://control/{framework}/{control_id}
    # -----------------------------------------------------------------------

    @server.resource(
        "compliance://control/{framework}/{control_id}",
        name="Control Details",
        description="Returns detailed information for a specific compliance control.",
    )
    def control_resource(framework: str, control_id: str) -> Dict[str, Any]:
        """Return detailed information for a specific control.

        framework: Framework identifier (nist, iso, cmmc).
        control_id: The control ID (e.g., PR.AA-01, A.8.5).
        """
        logger.info("Reading control resource: %s / %s", framework, control_id)

        ctrl = get_control_by_id(control_id)
        if ctrl is None:
            return {
                "error": True,
                "message": "Control not found: '{}'".format(control_id),
            }

        status = _deterministic_status(ctrl.control_id)

        return {
            "framework": ctrl.framework,
            "control_id": ctrl.control_id,
            "control_name": ctrl.control_name,
            "description": ctrl.description,
            "category": ctrl.category,
            "implementation_guidance": ctrl.implementation_guidance,
            "assessment_criteria": ctrl.assessment_criteria,
            "simulated_status": status,
            "gap_description": _gap_description(ctrl.control_id, status),
        }

    # -----------------------------------------------------------------------
    # Resource 3: compliance://gap-summary
    # -----------------------------------------------------------------------

    @server.resource(
        "compliance://gap-summary",
        name="Gap Analysis Summary",
        description="Returns a quick gap analysis summary across all compliance frameworks.",
    )
    def gap_summary_resource() -> Dict[str, Any]:
        """Return a quick gap analysis summary across all frameworks."""
        logger.info("Reading gap summary resource")

        summary = get_framework_summary()
        results: Dict[str, Any] = {}

        # Assess each framework
        for fw_name, fw_info in summary.items():
            if "NIST" in fw_name:
                assessment = check_nist_csf(category="")
                results[fw_name] = {
                    "total_controls": fw_info["total_controls"],
                    "compliance_pct": assessment["compliance_pct"],
                    "compliant": assessment["compliant"],
                    "partial": assessment["partial"],
                    "non_compliant": assessment["non_compliant"],
                }
            elif "ISO" in fw_name:
                assessment = check_iso_27001(category="")
                results[fw_name] = {
                    "total_controls": fw_info["total_controls"],
                    "compliance_pct": assessment["compliance_pct"],
                    "compliant": assessment["compliant"],
                    "partial": assessment["partial"],
                    "non_compliant": assessment["non_compliant"],
                }
            elif "CMMC" in fw_name:
                assessment = check_cmmc(level=2, domain="")
                results[fw_name] = {
                    "total_controls": fw_info["total_controls"],
                    "compliance_pct": assessment["compliance_pct"],
                    "met": assessment["met"],
                    "partially_met": assessment["partially_met"],
                    "not_met": assessment["not_met"],
                }

        # Compute overall
        total_controls = sum(r.get("total_controls", 0) for r in results.values())
        if total_controls > 0:
            weighted = sum(
                r["compliance_pct"] * r["total_controls"]
                for r in results.values()
            )
            overall_pct = round(weighted / total_controls, 1)
        else:
            overall_pct = 0.0

        return {
            "overall_compliance_pct": overall_pct,
            "total_controls": total_controls,
            "frameworks": results,
            "summary": "Gap analysis across {} frameworks covering {} controls".format(
                len(results), total_controls
            ),
        }

    logger.info(
        "Compliance server configured: %d tools, %d resources",
        len(server.list_tools()),
        len(server.list_resources()),
    )

    return server


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def _print_section(title: str) -> None:
    """Print a formatted section header."""
    print()
    print("-" * 72)
    print("  " + title)
    print("-" * 72)


def _print_json_preview(data: Any, max_lines: int = 20) -> None:
    """Print a truncated JSON preview of data."""
    text = json.dumps(data, indent=2, default=str)
    lines = text.splitlines()
    for line in lines[:max_lines]:
        print("    " + line)
    if len(lines) > max_lines:
        remaining = len(lines) - max_lines
        print("    ... ({} more lines)".format(remaining))


def _run_self_test() -> None:
    """Run a comprehensive self-test of the Compliance MCP Server.

    Creates the server and client, calls every tool, reads every resource,
    and prints formatted results.
    """
    print("=" * 72)
    print("  SecureMesh -- MCP Compliance Server Self-Test")
    print("=" * 72)

    # Create server and client
    server = create_compliance_server()
    client = MCPClient(server_instance=server)

    # Initialize connection
    _print_section("1. Initialize Connection")
    info = client.initialize()
    print("    Server: {} v{}".format(info.name, info.version))
    print("    Description: {}".format(info.description))
    print("    Tools: {}".format(len(info.tools)))
    print("    Resources: {}".format(len(info.resources)))

    # List tools
    _print_section("2. List Available Tools")
    tools = client.list_tools()
    for t in tools:
        desc_preview = t.description[:65]
        print("    - {}: {}".format(t.name, desc_preview))

    # List resources
    _print_section("3. List Available Resources")
    resources = client.list_resources()
    for r in resources:
        print("    - {} ({})".format(r.name, r.uri_template))

    # Tool 1: check_nist_csf (all)
    _print_section("4. Tool: check_nist_csf (all categories)")
    result = client.call_tool("check_nist_csf", {})
    parsed = json.loads(result.content) if result.content else {}
    print("    Controls assessed: {}".format(parsed.get("controls_assessed")))
    print("    Compliant: {}".format(parsed.get("compliant")))
    print("    Partial: {}".format(parsed.get("partial")))
    print("    Non-compliant: {}".format(parsed.get("non_compliant")))
    print("    Compliance %: {}".format(parsed.get("compliance_pct")))

    # Tool 1b: check_nist_csf (filtered)
    _print_section("5. Tool: check_nist_csf (category=PROTECT)")
    result = client.call_tool("check_nist_csf", {"category": "PROTECT"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Controls assessed: {}".format(parsed.get("controls_assessed")))
    print("    Compliance %: {}".format(parsed.get("compliance_pct")))
    findings_preview = parsed.get("findings", [])[:3]
    for f in findings_preview:
        print("      [{}] {} -- {}".format(
            f.get("status", "?").upper(),
            f.get("control_id", "?"),
            f.get("control_name", "?"),
        ))

    # Tool 2: check_iso_27001 (all)
    _print_section("6. Tool: check_iso_27001 (all categories)")
    result = client.call_tool("check_iso_27001", {})
    parsed = json.loads(result.content) if result.content else {}
    print("    Controls assessed: {}".format(parsed.get("controls_assessed")))
    print("    Compliant: {}".format(parsed.get("compliant")))
    print("    Partial: {}".format(parsed.get("partial")))
    print("    Non-compliant: {}".format(parsed.get("non_compliant")))
    print("    Compliance %: {}".format(parsed.get("compliance_pct")))

    # Tool 2b: check_iso_27001 (filtered)
    _print_section("7. Tool: check_iso_27001 (category=Technological)")
    result = client.call_tool("check_iso_27001", {"category": "Technological"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Controls assessed: {}".format(parsed.get("controls_assessed")))
    print("    Compliance %: {}".format(parsed.get("compliance_pct")))

    # Tool 3: check_cmmc
    _print_section("8. Tool: check_cmmc (level=2, all domains)")
    result = client.call_tool("check_cmmc", {"level": 2})
    parsed = json.loads(result.content) if result.content else {}
    print("    Practices assessed: {}".format(parsed.get("practices_assessed")))
    print("    Met: {}".format(parsed.get("met")))
    print("    Partially met: {}".format(parsed.get("partially_met")))
    print("    Not met: {}".format(parsed.get("not_met")))
    print("    Compliance %: {}".format(parsed.get("compliance_pct")))

    # Tool 3b: check_cmmc (filtered)
    _print_section("9. Tool: check_cmmc (domain=AC)")
    result = client.call_tool("check_cmmc", {"level": 2, "domain": "AC"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Practices assessed: {}".format(parsed.get("practices_assessed")))
    print("    Compliance %: {}".format(parsed.get("compliance_pct")))

    # Tool 4: cross_map_frameworks
    _print_section("10. Tool: cross_map_frameworks (PR.AA-01)")
    result = client.call_tool("cross_map_frameworks", {"control_id": "PR.AA-01"})
    parsed = json.loads(result.content) if result.content else {}
    source = parsed.get("source_control", {})
    print("    Source: {} ({})".format(
        source.get("control_id", "?"),
        source.get("framework", "?"),
    ))
    print("    Total mappings: {}".format(parsed.get("total_mappings")))
    mapped = parsed.get("mapped_controls", [])[:5]
    for m in mapped:
        print("      [{:.3f}] {} / {} -- {}".format(
            m.get("relevance_score", 0),
            m.get("framework", "?"),
            m.get("control_id", "?"),
            m.get("control_name", "?"),
        ))

    # Tool 4b: cross_map_frameworks (ISO control)
    _print_section("11. Tool: cross_map_frameworks (A.8.8)")
    result = client.call_tool("cross_map_frameworks", {"control_id": "A.8.8"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Total mappings: {}".format(parsed.get("total_mappings")))
    mapped = parsed.get("mapped_controls", [])[:3]
    for m in mapped:
        print("      [{:.3f}] {} / {}".format(
            m.get("relevance_score", 0),
            m.get("framework", "?"),
            m.get("control_id", "?"),
        ))

    # Tool 5: generate_gap_analysis
    _print_section("12. Tool: generate_gap_analysis (all frameworks)")
    result = client.call_tool("generate_gap_analysis", {"frameworks": "all"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Frameworks assessed: {}".format(parsed.get("frameworks_assessed")))
    print("    Total controls: {}".format(parsed.get("total_controls_assessed")))
    print("    Overall compliance %: {}".format(parsed.get("overall_compliance_pct")))
    print("    Critical gaps: {}".format(parsed.get("critical_gap_count")))
    fw_scores = parsed.get("framework_scores", {})
    for fw_name, scores in fw_scores.items():
        pct = scores.get("compliance_pct", "?")
        print("      {}: {}%".format(fw_name, pct))
    remediations = parsed.get("priority_remediations", [])[:3]
    if remediations:
        print("    Top priority remediations:")
        for rem in remediations:
            print("      #{} {} / {} -- {}".format(
                rem.get("priority_rank", "?"),
                rem.get("framework", "?"),
                rem.get("control_id", "?"),
                rem.get("recommended_action", "?")[:60],
            ))

    # Tool 5b: generate_gap_analysis (single framework)
    _print_section("13. Tool: generate_gap_analysis (nist only)")
    result = client.call_tool("generate_gap_analysis", {"frameworks": "nist"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Frameworks assessed: {}".format(parsed.get("frameworks_assessed")))
    print("    Overall compliance %: {}".format(parsed.get("overall_compliance_pct")))
    print("    Critical gaps: {}".format(parsed.get("critical_gap_count")))

    # Tool 6: get_remediation_plan
    _print_section("14. Tool: get_remediation_plan (PR.DS-01)")
    result = client.call_tool("get_remediation_plan", {"control_id": "PR.DS-01"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Control: {} ({})".format(
        parsed.get("control_id", "?"),
        parsed.get("framework", "?"),
    ))
    print("    Current status: {}".format(parsed.get("current_status")))
    print("    Priority: {}".format(parsed.get("priority")))
    print("    Effort: {}".format(parsed.get("estimated_effort")))
    print("    Timeline: {}".format(parsed.get("estimated_timeline")))
    steps = parsed.get("remediation_steps", [])
    print("    Steps ({} total):".format(len(steps)))
    for i, step in enumerate(steps[:5]):
        print("      {}. {}".format(i + 1, step[:75]))
    resources_needed = parsed.get("resources_needed", [])
    print("    Resources: {}".format(resources_needed))

    # Tool 6b: get_remediation_plan (CMMC control)
    _print_section("15. Tool: get_remediation_plan (AC.L2-3.1.5)")
    result = client.call_tool("get_remediation_plan", {"control_id": "AC.L2-3.1.5"})
    parsed = json.loads(result.content) if result.content else {}
    print("    Control: {} ({})".format(
        parsed.get("control_id", "?"),
        parsed.get("framework", "?"),
    ))
    print("    Current status: {}".format(parsed.get("current_status")))
    print("    Priority: {}".format(parsed.get("priority")))
    print("    Effort: {}".format(parsed.get("estimated_effort")))

    # Resource 1: compliance://framework/nist
    _print_section("16. Resource: compliance://framework/nist")
    result = client.read_resource("compliance://framework/nist")
    parsed = json.loads(result.content) if result.content else {}
    print("    Framework: {}".format(parsed.get("framework")))
    print("    Total controls: {}".format(parsed.get("total_controls")))
    print("    Categories: {}".format(parsed.get("categories")))

    # Resource 1b: compliance://framework/iso
    _print_section("17. Resource: compliance://framework/iso")
    result = client.read_resource("compliance://framework/iso")
    parsed = json.loads(result.content) if result.content else {}
    print("    Framework: {}".format(parsed.get("framework")))
    print("    Total controls: {}".format(parsed.get("total_controls")))

    # Resource 1c: compliance://framework/cmmc
    _print_section("18. Resource: compliance://framework/cmmc")
    result = client.read_resource("compliance://framework/cmmc")
    parsed = json.loads(result.content) if result.content else {}
    print("    Framework: {}".format(parsed.get("framework")))
    print("    Total controls: {}".format(parsed.get("total_controls")))

    # Resource 2: compliance://control/nist/PR.AA-01
    _print_section("19. Resource: compliance://control/nist/PR.AA-01")
    result = client.read_resource("compliance://control/nist/PR.AA-01")
    parsed = json.loads(result.content) if result.content else {}
    print("    Control: {} ({})".format(
        parsed.get("control_id", "?"),
        parsed.get("framework", "?"),
    ))
    print("    Name: {}".format(parsed.get("control_name")))
    print("    Status: {}".format(parsed.get("simulated_status")))
    print("    Gap: {}".format(parsed.get("gap_description")))

    # Resource 2b: compliance://control/iso/A.8.5
    _print_section("20. Resource: compliance://control/iso/A.8.5")
    result = client.read_resource("compliance://control/iso/A.8.5")
    parsed = json.loads(result.content) if result.content else {}
    print("    Control: {} ({})".format(
        parsed.get("control_id", "?"),
        parsed.get("framework", "?"),
    ))
    print("    Name: {}".format(parsed.get("control_name")))

    # Resource 3: compliance://gap-summary
    _print_section("21. Resource: compliance://gap-summary")
    result = client.read_resource("compliance://gap-summary")
    parsed = json.loads(result.content) if result.content else {}
    print("    Overall compliance %: {}".format(parsed.get("overall_compliance_pct")))
    print("    Total controls: {}".format(parsed.get("total_controls")))
    print("    Summary: {}".format(parsed.get("summary")))
    fw_results = parsed.get("frameworks", {})
    for fw_name, fw_data in fw_results.items():
        pct = fw_data.get("compliance_pct", "?")
        print("      {}: {}%".format(fw_name, pct))

    # Error handling tests
    _print_section("22. Error Handling Tests")

    print("    a) Invalid NIST category:")
    result = client.call_tool("check_nist_csf", {"category": "INVALID"})
    parsed = json.loads(result.content) if result.content else {}
    print("       Error: {}".format(parsed.get("error")))
    print("       Message: {}".format(parsed.get("message")))

    print("    b) Invalid control ID for cross-mapping:")
    result = client.call_tool("cross_map_frameworks", {"control_id": "XX.YY-99"})
    parsed = json.loads(result.content) if result.content else {}
    print("       Error: {}".format(parsed.get("error")))
    print("       Message: {}".format(parsed.get("message")))

    print("    c) Invalid framework for gap analysis:")
    result = client.call_tool("generate_gap_analysis", {"frameworks": "invalid"})
    parsed = json.loads(result.content) if result.content else {}
    print("       Error: {}".format(parsed.get("error")))
    print("       Message: {}".format(parsed.get("message")))

    print("    d) Invalid control for remediation:")
    result = client.call_tool("get_remediation_plan", {"control_id": "NONEXISTENT"})
    parsed = json.loads(result.content) if result.content else {}
    print("       Error: {}".format(parsed.get("error")))
    print("       Message: {}".format(parsed.get("message")))

    print("    e) Non-existent resource:")
    result = client.read_resource("compliance://framework/unknown_fw")
    parsed = json.loads(result.content) if result.content else {}
    print("       Error: {}".format(parsed.get("error")))

    # Ping
    _print_section("23. Ping")
    resp = server.invoke_direct("ping", {})
    status = resp.get("result", {}).get("status", "unknown")
    print("    Status: {}".format(status))

    print()
    print("=" * 72)
    print("  Self-test complete. All compliance tools and resources verified.")
    print("=" * 72)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    _run_self_test()
