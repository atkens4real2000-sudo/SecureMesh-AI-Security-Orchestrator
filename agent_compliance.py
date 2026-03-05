"""
SecureMesh -- COMPLIANCE A2A Agent.

Agent-to-Agent protocol agent that maps security findings to compliance
frameworks (NIST CSF 2.0, ISO 27001:2022, CMMC Level 2), identifies
compliance gaps, and generates prioritised remediation plans.

Subclasses ``A2AAgent`` from ``a2a_protocol`` and connects to the
``mcp_compliance`` MCP server for all compliance assessment operations.

Capabilities
------------
* **Compliance Mapping** -- Map vulnerability scan findings (from RECON or
  other agents) to specific compliance framework controls.
* **Gap Analysis** -- Identify controls that are non-compliant or partially
  compliant across all supported frameworks.
* **Remediation Planning** -- Build prioritised remediation roadmaps with
  effort estimates and timelines.
* **Cross-Framework Mapping** -- Show how a single control relates to
  requirements in other frameworks.
* **Framework-Specific Checks** -- Run targeted assessments against one
  framework (NIST CSF, ISO 27001, or CMMC).

Author: Akintade Akinokun
License: MIT
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Path setup -- allow sibling imports when running as a script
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
# Logger
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants -- supported framework identifiers
# ---------------------------------------------------------------------------

FRAMEWORK_NIST: str = "nist"
FRAMEWORK_ISO: str = "iso"
FRAMEWORK_CMMC: str = "cmmc"
FRAMEWORK_ALL: str = "all"

SUPPORTED_FRAMEWORKS: List[str] = [FRAMEWORK_NIST, FRAMEWORK_ISO, FRAMEWORK_CMMC]

# Severity ordering for gap prioritisation
SEVERITY_ORDER: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}

# MCP server name used for connect_mcp / call_mcp_tool
MCP_SERVER_NAME: str = "mcp_compliance"

# ---------------------------------------------------------------------------
# Keyword sets used for intent detection in natural-language messages
# ---------------------------------------------------------------------------

_KEYWORDS_GAP: List[str] = ["gap", "gaps", "gap-analysis", "gap analysis", "missing"]
_KEYWORDS_REMEDIATION: List[str] = [
    "remediation", "remediate", "fix", "plan", "roadmap", "prioriti",
]
_KEYWORDS_NIST: List[str] = ["nist", "csf", "nist csf"]
_KEYWORDS_ISO: List[str] = ["iso", "27001", "iso 27001"]
_KEYWORDS_CMMC: List[str] = ["cmmc", "level 2", "cmmc level"]
_KEYWORDS_COMPLIANCE: List[str] = [
    "compliance", "compliant", "map", "mapping", "assess", "check", "audit",
]
_KEYWORDS_CROSS_MAP: List[str] = ["cross-map", "cross map", "crossmap", "cross-framework"]


# =========================================================================
#  Agent Card
# =========================================================================

COMPLIANCE_CARD: AgentCard = create_agent_card(
    name="COMPLIANCE",
    description="Compliance Framework Mapping & Gap Analysis Agent",
    skills=[
        create_security_skill(
            "compliance-map",
            "Compliance Mapping",
            "Map security findings to NIST CSF 2.0, ISO 27001, and CMMC Level 2 controls",
            tags=["compliance", "mapping", "nist", "iso", "cmmc"],
            examples=[
                "Check NIST CSF compliance for scan results",
                "Map findings to ISO 27001",
            ],
        ),
        create_security_skill(
            "gap-analysis",
            "Gap Analysis",
            "Identify compliance gaps and prioritize remediation",
            tags=["compliance", "gap-analysis", "audit"],
            examples=[
                "Generate gap analysis across all frameworks",
                "What are our biggest compliance gaps?",
            ],
        ),
        create_security_skill(
            "remediation-plan",
            "Remediation Planning",
            "Create prioritized remediation plans for compliance gaps",
            tags=["compliance", "remediation", "planning"],
            examples=[
                "Create remediation plan for NIST CSF gaps",
                "Prioritize compliance fixes",
            ],
        ),
    ],
    version="1.0.0",
)


# =========================================================================
#  ComplianceAgent
# =========================================================================

class ComplianceAgent(A2AAgent):
    """Compliance Framework Mapping & Gap Analysis Agent.

    Connects to the ``mcp_compliance`` MCP server and exposes three core
    skills through the A2A protocol:

    1. **compliance-map** -- Full compliance mapping across frameworks.
    2. **gap-analysis** -- Identify and prioritise compliance gaps.
    3. **remediation-plan** -- Build actionable remediation roadmaps.

    The agent can accept raw vulnerability findings (e.g. from a RECON
    agent) embedded as data parts in the incoming task message and factor
    them into compliance assessments.
    """

    COLOR: str = "\033[92m"   # Green
    RESET: str = "\033[0m"

    # ---------------------------------------------------------------------
    # Initialisation
    # ---------------------------------------------------------------------

    def __init__(self, feed: Any = None) -> None:
        """Initialise the COMPLIANCE agent.

        Parameters
        ----------
        feed:
            Optional ``ActivityFeed`` instance for structured event logging.
        """
        super().__init__(COMPLIANCE_CARD, feed=feed)
        self._assessment_results: Dict[str, Dict[str, Any]] = {}
        self._gap_results: Dict[str, Dict[str, Any]] = {}
        self._remediation_cache: Dict[str, Dict[str, Any]] = {}
        logger.info("ComplianceAgent initialised")

    # ---------------------------------------------------------------------
    # MCP Setup
    # ---------------------------------------------------------------------

    def setup_mcp(self) -> None:
        """Create and connect the ``mcp_compliance`` MCP server.

        Imports ``create_compliance_server`` from :mod:`mcp_compliance`,
        wraps it in an ``MCPClient``, initialises the client, and registers
        it under the name ``mcp_compliance``.
        """
        from mcp_compliance import create_compliance_server  # noqa: E402

        server = create_compliance_server()
        client = MCPClient(server_instance=server)
        client.initialize()
        self.connect_mcp(MCP_SERVER_NAME, client)
        logger.info("ComplianceAgent: MCP compliance server connected")
        self._feed_log(
            "setup_complete",
            "COMPLIANCE agent MCP setup complete",
            data={"mcp_server": MCP_SERVER_NAME},
        )

    # ---------------------------------------------------------------------
    # MCP Tool Call Helper
    # ---------------------------------------------------------------------

    def _mcp_call(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Call an MCP tool and return the parsed result dictionary.

        The base-class ``call_mcp_tool`` returns a wrapper dict whose
        ``"result"`` value is an ``MCPToolResult`` object with a JSON-
        serialised ``.content`` string.  This helper unwraps that into a
        plain Python dict for convenient downstream use.

        Parameters
        ----------
        tool_name:
            Name of the MCP tool to invoke.
        arguments:
            Keyword arguments for the tool.

        Returns
        -------
        dict
            Parsed tool output.

        Raises
        ------
        RuntimeError
            If the MCP call fails or the result cannot be parsed.
        """
        raw = self.call_mcp_tool(MCP_SERVER_NAME, tool_name, arguments)

        # raw may be {"result": MCPToolResult} or a plain dict
        result_obj = raw.get("result", raw) if isinstance(raw, dict) else raw

        # If it's an MCPToolResult, parse the JSON content
        if hasattr(result_obj, "content"):
            if result_obj.is_error:
                raise RuntimeError(
                    "MCP tool {} error: {}".format(tool_name, result_obj.error_message)
                )
            try:
                return json.loads(result_obj.content)
            except (json.JSONDecodeError, TypeError):
                return {"raw_content": result_obj.content}

        # Already a dict
        if isinstance(result_obj, dict):
            return result_obj

        return {"raw_content": str(result_obj)}

    # =====================================================================
    #  process_task -- main entry point (required by A2AAgent)
    # =====================================================================

    def process_task(self, task: A2ATask) -> A2ATask:
        """Route an incoming task to the appropriate skill handler.

        Routing logic
        -------------
        1. Extract the user's text message and any embedded findings data.
        2. Detect intent via keyword matching against known keyword sets.
        3. Dispatch to ``_handle_gap_analysis``, ``_handle_remediation_plan``,
           ``_handle_framework_check``, or ``_handle_compliance_mapping``.
        4. On error, transition the task to ``TASK_FAILED``.

        Parameters
        ----------
        task:
            The inbound ``A2ATask`` with at least one user message.

        Returns
        -------
        A2ATask
            The task updated with status, artifacts, and response messages.
        """
        try:
            # Extract user text from the latest message
            user_text = ""
            for msg in reversed(task.messages):
                if msg.role == "user":
                    user_text = msg.get_text()
                    break

            text_lower = user_text.lower()

            # Extract findings from data parts (e.g. from RECON agent output)
            findings = self._extract_findings_from_artifacts(task)

            # Detect framework preference
            framework_pref = self._extract_framework_preference(text_lower)

            # --- Intent routing ---------------------------------------------------

            # 1. Remediation plan (check before gap analysis since
            #    remediation requests may also mention "gaps")
            if any(kw in text_lower for kw in _KEYWORDS_REMEDIATION):
                focus = self._extract_focus_area(text_lower)
                return self._handle_remediation_plan(
                    task, findings=findings, focus_area=focus,
                )

            # 2. Gap analysis
            if any(kw in text_lower for kw in _KEYWORDS_GAP):
                return self._handle_gap_analysis(
                    task, findings=findings, frameworks=framework_pref,
                )

            # 3. Cross-framework mapping (explicit request for cross-map)
            if any(kw in text_lower for kw in _KEYWORDS_CROSS_MAP):
                control_id = self._extract_control_id(text_lower)
                if control_id:
                    return self._handle_cross_map(task, control_id)

            # 4. Single-framework check
            if framework_pref != FRAMEWORK_ALL:
                category = self._extract_category(text_lower, framework_pref)
                return self._handle_framework_check(
                    task,
                    framework=framework_pref,
                    category=category,
                    findings=findings,
                )

            # 5. Default -- full compliance mapping
            return self._handle_compliance_mapping(
                task, findings=findings, frameworks=framework_pref,
            )

        except Exception as exc:
            logger.exception("ComplianceAgent.process_task failed: %s", exc)
            error_text = "Compliance assessment error: {}".format(str(exc))
            task.update_status(
                TASK_FAILED,
                Message.text("agent", error_text),
            )
            return task

    # =====================================================================
    #  Skill Handlers
    # =====================================================================

    # -----------------------------------------------------------------
    # 1. Full compliance mapping
    # -----------------------------------------------------------------

    def _handle_compliance_mapping(
        self,
        task: A2ATask,
        findings: Optional[List[Dict[str, Any]]] = None,
        frameworks: str = "all",
    ) -> A2ATask:
        """Map findings to all three compliance frameworks.

        Calls ``check_nist_csf``, ``check_iso_27001``, and ``check_cmmc``
        on the MCP server, then cross-maps key non-compliant controls.
        Produces a comprehensive compliance-mapping artifact.

        Parameters
        ----------
        task:
            The current A2A task.
        findings:
            Optional vulnerability findings list from an upstream agent.
        frameworks:
            Which frameworks to assess (``"all"``, ``"nist"``, etc.).

        Returns
        -------
        A2ATask
            Updated task with compliance mapping artifact.
        """
        self._feed_log(
            "compliance_mapping_start",
            "Starting compliance mapping across frameworks",
            data={"frameworks": frameworks, "findings_count": len(findings or [])},
        )

        results: Dict[str, Any] = {}
        cross_mappings: List[Dict[str, Any]] = []
        non_compliant_ids: List[str] = []

        fw_lower = frameworks.lower()

        # --- NIST CSF 2.0 ---
        if fw_lower in ("all", "nist"):
            nist_result = self._mcp_call("check_nist_csf", {"category": ""})
            results["NIST CSF 2.0"] = nist_result
            for f in nist_result.get("findings", []):
                if f.get("status") == "non_compliant":
                    non_compliant_ids.append(f["control_id"])

        # --- ISO 27001:2022 ---
        if fw_lower in ("all", "iso"):
            iso_result = self._mcp_call("check_iso_27001", {"category": ""})
            results["ISO 27001:2022"] = iso_result
            for f in iso_result.get("findings", []):
                if f.get("status") == "non_compliant":
                    non_compliant_ids.append(f["control_id"])

        # --- CMMC Level 2 ---
        if fw_lower in ("all", "cmmc"):
            cmmc_result = self._mcp_call("check_cmmc", {"level": 2, "domain": ""})
            results["CMMC Level 2"] = cmmc_result
            for f in cmmc_result.get("findings", []):
                if f.get("status") == "not_met":
                    non_compliant_ids.append(f["control_id"])

        # Cross-map a sample of non-compliant controls (up to 5)
        for ctrl_id in non_compliant_ids[:5]:
            try:
                mapping = self._mcp_call(
                    "cross_map_frameworks",
                    {"control_id": ctrl_id},
                )
                cross_mappings.append(mapping)
            except Exception as exc:
                logger.warning("Cross-map failed for %s: %s", ctrl_id, exc)

        # Build overall compliance score
        overall_score = self._calculate_overall_compliance_score(results)

        # Adjust scores if real findings were provided
        findings_impact = {}
        if findings:
            findings_impact = self._assess_findings_impact(findings)

        # Executive summary
        executive_summary = self._generate_executive_summary(results)

        # Compliance matrix
        compliance_matrix = self._format_compliance_matrix(results)

        # Build artifact payload
        artifact_data: Dict[str, Any] = {
            "assessment_type": "compliance_mapping",
            "frameworks_assessed": list(results.keys()),
            "overall_score": overall_score,
            "framework_results": {},
            "cross_framework_mappings": cross_mappings,
            "compliance_matrix": compliance_matrix,
            "executive_summary": executive_summary,
            "findings_impact": findings_impact,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        # Per-framework summaries (exclude verbose findings lists)
        for fw_name, fw_result in results.items():
            summary_keys = [
                "framework", "controls_assessed", "practices_assessed",
                "compliant", "partial", "non_compliant",
                "met", "partially_met", "not_met",
                "compliance_pct",
            ]
            fw_summary = {
                k: v for k, v in fw_result.items() if k in summary_keys
            }
            artifact_data["framework_results"][fw_name] = fw_summary

        # Store for later use by gap / remediation handlers
        self._assessment_results = results

        # Add artifact and complete task
        artifact = Artifact.from_data(
            name="compliance-mapping",
            data=artifact_data,
            description="Compliance mapping across {} framework(s)".format(
                len(results)
            ),
        )
        task.add_artifact(artifact)

        # Response message
        fw_lines = []
        for fw_name, fw_result in results.items():
            pct = fw_result.get("compliance_pct", 0)
            fw_lines.append("  - {}: {:.1f}% compliant".format(fw_name, pct))
        fw_summary_text = "\n".join(fw_lines)
        response_text = (
            "Compliance mapping complete.\n"
            "Overall score: {:.1f}%\n"
            "Framework scores:\n{}\n"
            "Non-compliant controls identified: {}\n"
            "Cross-framework mappings generated: {}"
        ).format(
            overall_score.get("overall_pct", 0),
            fw_summary_text,
            len(non_compliant_ids),
            len(cross_mappings),
        )
        task.update_status(TASK_COMPLETED, Message.text("agent", response_text))

        self._feed_log(
            "compliance_mapping_complete",
            "Compliance mapping finished: {:.1f}% overall".format(
                overall_score.get("overall_pct", 0)
            ),
            data={"overall_pct": overall_score.get("overall_pct", 0)},
        )
        return task

    # -----------------------------------------------------------------
    # 2. Gap analysis
    # -----------------------------------------------------------------

    def _handle_gap_analysis(
        self,
        task: A2ATask,
        findings: Optional[List[Dict[str, Any]]] = None,
        frameworks: str = "all",
    ) -> A2ATask:
        """Generate comprehensive gap analysis.

        Calls ``generate_gap_analysis`` via MCP, then enriches critical gaps
        with cross-framework mappings and priority scoring.

        Parameters
        ----------
        task:
            The current A2A task.
        findings:
            Optional vulnerability findings from upstream agents.
        frameworks:
            Frameworks to include (``"all"`` or comma-separated).

        Returns
        -------
        A2ATask
            Updated task with gap analysis artifact.
        """
        self._feed_log(
            "gap_analysis_start",
            "Starting gap analysis",
            data={"frameworks": frameworks},
        )

        # Run unified gap analysis
        gap_result = self._mcp_call(
            "generate_gap_analysis",
            {"frameworks": frameworks},
        )

        if gap_result.get("error"):
            error_msg = gap_result.get("message", "Gap analysis failed")
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

        # Enrich critical gaps with cross-framework mappings
        critical_gaps = gap_result.get("critical_gaps", [])
        enriched_gaps: List[Dict[str, Any]] = []

        for gap in critical_gaps[:10]:
            enriched = dict(gap)
            try:
                cross_map = self._mcp_call(
                    "cross_map_frameworks",
                    {"control_id": gap["control_id"]},
                )
                related_count = cross_map.get("total_mappings", 0)
                enriched["cross_framework_count"] = related_count
                top_related = cross_map.get("mapped_controls", [])[:3]
                enriched["related_controls"] = top_related
            except Exception as exc:
                logger.warning(
                    "Cross-map enrichment failed for %s: %s",
                    gap.get("control_id", "?"), exc,
                )
                enriched["cross_framework_count"] = 0
                enriched["related_controls"] = []
            enriched_gaps.append(enriched)

        # Prioritise gaps
        prioritised = self._prioritize_gaps(enriched_gaps)

        # Compute risk scores
        for idx, gap in enumerate(prioritised):
            gap["priority_rank"] = idx + 1
            cross_count = gap.get("cross_framework_count", 0)
            gap["risk_score"] = self._compute_gap_risk_score(gap, cross_count)

        # Build findings impact if applicable
        findings_impact = {}
        if findings:
            findings_impact = self._assess_findings_impact(findings)

        # Build artifact
        artifact_data: Dict[str, Any] = {
            "assessment_type": "gap_analysis",
            "frameworks_assessed": gap_result.get("frameworks_assessed", []),
            "total_controls_assessed": gap_result.get("total_controls_assessed", 0),
            "overall_compliance_pct": gap_result.get("overall_compliance_pct", 0),
            "critical_gap_count": gap_result.get("critical_gap_count", 0),
            "framework_scores": gap_result.get("framework_scores", {}),
            "prioritised_gaps": prioritised,
            "findings_impact": findings_impact,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        # Cache results
        self._gap_results = artifact_data

        artifact = Artifact.from_data(
            name="gap-analysis",
            data=artifact_data,
            description="Gap analysis across {} framework(s) -- {} critical gaps".format(
                len(gap_result.get("frameworks_assessed", [])),
                gap_result.get("critical_gap_count", 0),
            ),
        )
        task.add_artifact(artifact)

        # Build response text
        gap_summary_lines = []
        for gap in prioritised[:5]:
            line = "  #{rank} [{fw}] {cid} - {name}".format(
                rank=gap.get("priority_rank", "?"),
                fw=gap.get("framework", "?"),
                cid=gap.get("control_id", "?"),
                name=gap.get("control_name", "Unknown"),
            )
            gap_summary_lines.append(line)
        gap_list_text = "\n".join(gap_summary_lines) if gap_summary_lines else "  (none)"

        response_text = (
            "Gap analysis complete.\n"
            "Overall compliance: {:.1f}%\n"
            "Critical gaps found: {}\n"
            "Top priority gaps:\n{}"
        ).format(
            gap_result.get("overall_compliance_pct", 0),
            gap_result.get("critical_gap_count", 0),
            gap_list_text,
        )
        task.update_status(TASK_COMPLETED, Message.text("agent", response_text))

        self._feed_log(
            "gap_analysis_complete",
            "Gap analysis finished: {} critical gaps".format(
                gap_result.get("critical_gap_count", 0)
            ),
        )
        return task

    # -----------------------------------------------------------------
    # 3. Remediation plan
    # -----------------------------------------------------------------

    def _handle_remediation_plan(
        self,
        task: A2ATask,
        findings: Optional[List[Dict[str, Any]]] = None,
        focus_area: Optional[str] = None,
    ) -> A2ATask:
        """Create a prioritised remediation plan.

        First runs a gap analysis to identify gaps, then calls
        ``get_remediation_plan`` for each critical gap to build a
        comprehensive remediation roadmap organised by priority.

        Parameters
        ----------
        task:
            The current A2A task.
        findings:
            Optional vulnerability findings from upstream agents.
        focus_area:
            Optional area to focus remediation (e.g. ``"access control"``).

        Returns
        -------
        A2ATask
            Updated task with remediation plan artifact.
        """
        self._feed_log(
            "remediation_plan_start",
            "Starting remediation planning",
            data={"focus_area": focus_area or "all"},
        )

        # Step 1: Run gap analysis to identify what needs remediation
        gap_result = self._mcp_call(
            "generate_gap_analysis",
            {"frameworks": "all"},
        )

        if gap_result.get("error"):
            error_msg = gap_result.get("message", "Gap analysis failed during remediation planning")
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

        # Step 2: For top critical gaps, get detailed remediation plans
        critical_gaps = gap_result.get("critical_gaps", [])
        priority_remediations = gap_result.get("priority_remediations", [])

        remediation_plans: List[Dict[str, Any]] = []
        plans_by_priority: Dict[str, List[Dict[str, Any]]] = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
        }

        # Get detailed plans for top gaps (limit to 15 to keep manageable)
        gaps_to_remediate = critical_gaps[:15]
        if focus_area:
            focus_lower = focus_area.lower()
            gaps_to_remediate = [
                g for g in gaps_to_remediate
                if focus_lower in g.get("control_name", "").lower()
                or focus_lower in g.get("gap_description", "").lower()
            ]
            # If focus filter resulted in empty list, use all critical gaps
            if not gaps_to_remediate:
                gaps_to_remediate = critical_gaps[:15]

        for gap in gaps_to_remediate:
            control_id = gap.get("control_id", "")
            if not control_id:
                continue
            try:
                plan = self._mcp_call(
                    "get_remediation_plan",
                    {"control_id": control_id},
                )
                if plan.get("error"):
                    logger.warning(
                        "Remediation plan error for %s: %s",
                        control_id, plan.get("message"),
                    )
                    continue
                remediation_plans.append(plan)
                priority = plan.get("priority", "high")
                if priority in plans_by_priority:
                    plans_by_priority[priority].append(plan)
                else:
                    plans_by_priority["high"].append(plan)
            except Exception as exc:
                logger.warning(
                    "Failed to get remediation plan for %s: %s", control_id, exc,
                )

        # Step 3: Estimate overall effort and timeline
        effort_summary = self._estimate_overall_effort(remediation_plans)

        # Step 4: Build comprehensive remediation artifact
        artifact_data: Dict[str, Any] = {
            "assessment_type": "remediation_plan",
            "total_gaps_addressed": len(remediation_plans),
            "overall_compliance_pct": gap_result.get("overall_compliance_pct", 0),
            "focus_area": focus_area or "all",
            "effort_summary": effort_summary,
            "plans_by_priority": {
                priority: [
                    {
                        "control_id": p.get("control_id", ""),
                        "control_name": p.get("control_name", ""),
                        "framework": p.get("framework", ""),
                        "current_status": p.get("current_status", ""),
                        "priority": p.get("priority", ""),
                        "estimated_effort": p.get("estimated_effort", ""),
                        "estimated_timeline": p.get("estimated_timeline", ""),
                        "remediation_steps": p.get("remediation_steps", [])[:5],
                        "resources_needed": p.get("resources_needed", []),
                    }
                    for p in plans
                ]
                for priority, plans in plans_by_priority.items()
                if plans
            },
            "quick_wins": self._identify_quick_wins(remediation_plans),
            "framework_scores": gap_result.get("framework_scores", {}),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        # Cache results
        self._remediation_cache = artifact_data

        artifact = Artifact.from_data(
            name="remediation-plan",
            data=artifact_data,
            description="Remediation plan covering {} gaps".format(
                len(remediation_plans)
            ),
        )
        task.add_artifact(artifact)

        # Build response text
        priority_counts = {
            p: len(plans) for p, plans in plans_by_priority.items() if plans
        }
        priority_summary_parts = []
        for p_name, p_count in priority_counts.items():
            priority_summary_parts.append("{}: {}".format(p_name, p_count))
        priority_text = ", ".join(priority_summary_parts) if priority_summary_parts else "none"

        quick_wins = artifact_data.get("quick_wins", [])
        quick_win_lines = []
        for qw in quick_wins[:3]:
            qw_line = "  - [{fw}] {cid}: {step}".format(
                fw=qw.get("framework", "?"),
                cid=qw.get("control_id", "?"),
                step=qw.get("first_step", "N/A"),
            )
            quick_win_lines.append(qw_line)
        quick_win_text = "\n".join(quick_win_lines) if quick_win_lines else "  (none identified)"

        response_text = (
            "Remediation plan generated.\n"
            "Gaps addressed: {}\n"
            "By priority -- {}\n"
            "Estimated timeline: {}\n"
            "Quick wins:\n{}"
        ).format(
            len(remediation_plans),
            priority_text,
            effort_summary.get("total_timeline", "N/A"),
            quick_win_text,
        )
        task.update_status(TASK_COMPLETED, Message.text("agent", response_text))

        self._feed_log(
            "remediation_plan_complete",
            "Remediation plan generated for {} gaps".format(len(remediation_plans)),
        )
        return task

    # -----------------------------------------------------------------
    # 4. Single-framework check
    # -----------------------------------------------------------------

    def _handle_framework_check(
        self,
        task: A2ATask,
        framework: str,
        category: Optional[str] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
    ) -> A2ATask:
        """Run a targeted compliance check against one framework.

        Routes to the appropriate MCP tool (``check_nist_csf``,
        ``check_iso_27001``, or ``check_cmmc``) and builds a
        single-framework artifact.

        Parameters
        ----------
        task:
            The current A2A task.
        framework:
            Framework identifier (``"nist"``, ``"iso"``, or ``"cmmc"``).
        category:
            Optional category/domain filter within the framework.
        findings:
            Optional upstream vulnerability findings.

        Returns
        -------
        A2ATask
            Updated task with single-framework compliance artifact.
        """
        self._feed_log(
            "framework_check_start",
            "Starting {} framework check".format(framework.upper()),
            data={"framework": framework, "category": category or "all"},
        )

        result: Dict[str, Any] = {}

        if framework == FRAMEWORK_NIST:
            result = self._mcp_call(
                "check_nist_csf",
                {"category": category or ""},
            )
        elif framework == FRAMEWORK_ISO:
            result = self._mcp_call(
                "check_iso_27001",
                {"category": category or ""},
            )
        elif framework == FRAMEWORK_CMMC:
            result = self._mcp_call(
                "check_cmmc",
                {"level": 2, "domain": category or ""},
            )
        else:
            error_msg = "Unsupported framework: {}".format(framework)
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

        if result.get("error"):
            error_msg = result.get("message", "Framework check failed")
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

        # Build artifact data
        compliance_pct = result.get("compliance_pct", 0)
        non_compliant_findings = [
            f for f in result.get("findings", [])
            if f.get("status") in ("non_compliant", "not_met")
        ]
        partial_findings = [
            f for f in result.get("findings", [])
            if f.get("status") in ("partial", "partially_met")
        ]

        artifact_data: Dict[str, Any] = {
            "assessment_type": "framework_check",
            "framework": result.get("framework", framework),
            "category_filter": category or "all",
            "compliance_pct": compliance_pct,
            "total_controls": result.get(
                "controls_assessed", result.get("practices_assessed", 0)
            ),
            "non_compliant_count": len(non_compliant_findings),
            "partial_count": len(partial_findings),
            "non_compliant_controls": non_compliant_findings[:20],
            "partial_controls": partial_findings[:20],
            "findings_count": len(findings or []),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        fw_display = result.get("framework", framework.upper())
        artifact = Artifact.from_data(
            name="framework-check-{}".format(framework),
            data=artifact_data,
            description="{} compliance check -- {:.1f}%".format(
                fw_display, compliance_pct,
            ),
        )
        task.add_artifact(artifact)

        response_text = (
            "{fw} compliance check complete.\n"
            "Category: {cat}\n"
            "Compliance score: {pct:.1f}%\n"
            "Non-compliant controls: {nc}\n"
            "Partially compliant: {pc}"
        ).format(
            fw=fw_display,
            cat=category or "all",
            pct=compliance_pct,
            nc=len(non_compliant_findings),
            pc=len(partial_findings),
        )
        task.update_status(TASK_COMPLETED, Message.text("agent", response_text))

        self._feed_log(
            "framework_check_complete",
            "{} check: {:.1f}% compliant".format(fw_display, compliance_pct),
        )
        return task

    # -----------------------------------------------------------------
    # 5. Cross-framework mapping
    # -----------------------------------------------------------------

    def _handle_cross_map(self, task: A2ATask, control_id: str) -> A2ATask:
        """Map a specific control to related controls in other frameworks.

        Parameters
        ----------
        task:
            The current A2A task.
        control_id:
            The control ID to cross-map.

        Returns
        -------
        A2ATask
            Updated task with cross-mapping artifact.
        """
        self._feed_log(
            "cross_map_start",
            "Cross-mapping control {}".format(control_id),
        )

        result = self._mcp_call(
            "cross_map_frameworks",
            {"control_id": control_id},
        )

        if result.get("error"):
            error_msg = result.get("message", "Cross-mapping failed")
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

        artifact = Artifact.from_data(
            name="cross-framework-map",
            data=result,
            description="Cross-framework mapping for {}".format(control_id),
        )
        task.add_artifact(artifact)

        mapped_count = result.get("total_mappings", 0)
        source = result.get("source_control", {})
        source_desc = "{} ({})".format(
            source.get("control_id", control_id),
            source.get("framework", "unknown"),
        )

        response_text = (
            "Cross-framework mapping for {}.\n"
            "Related controls found: {}\n"
        ).format(source_desc, mapped_count)

        # List top 5 mappings
        mapped = result.get("mapped_controls", [])
        for m in mapped[:5]:
            response_text += "  - [{fw}] {cid}: {name} (relevance: {score})\n".format(
                fw=m.get("framework", "?"),
                cid=m.get("control_id", "?"),
                name=m.get("control_name", "?"),
                score=m.get("relevance_score", 0),
            )

        task.update_status(TASK_COMPLETED, Message.text("agent", response_text))
        self._feed_log(
            "cross_map_complete",
            "Cross-mapping complete: {} related controls".format(mapped_count),
        )
        return task

    # =====================================================================
    #  Data Extraction Helpers
    # =====================================================================

    def _extract_findings_from_artifacts(self, task: A2ATask) -> List[Dict[str, Any]]:
        """Extract security findings from incoming task artifacts or messages.

        Looks at all messages for data parts that contain vulnerability scan
        results, open-port lists, or CVE data.  Converts them into a
        normalised list of finding dictionaries.

        Parameters
        ----------
        task:
            The A2A task whose messages and artifacts are inspected.

        Returns
        -------
        list
            List of finding dictionaries (may be empty).
        """
        findings: List[Dict[str, Any]] = []

        # Check message data parts
        for msg in task.messages:
            data = msg.get_data()
            if data is None:
                continue
            # Direct findings list
            if isinstance(data.get("findings"), list):
                findings.extend(data["findings"])
            # Nested under scan_results
            elif isinstance(data.get("scan_results"), list):
                findings.extend(data["scan_results"])
            # Single finding object
            elif data.get("type") in ("open_port", "vulnerability", "misconfiguration"):
                findings.append(data)

        # Check existing artifacts (e.g. from a RECON agent chain)
        for artifact in task.artifacts:
            art_data = artifact.get_data()
            if art_data is None:
                continue
            if isinstance(art_data.get("findings"), list):
                findings.extend(art_data["findings"])
            elif isinstance(art_data.get("vulnerabilities"), list):
                findings.extend(art_data["vulnerabilities"])

        return findings

    def _extract_framework_preference(self, text: str) -> str:
        """Determine which framework(s) the user is asking about.

        Scans the lowercased text for framework-specific keywords and
        returns the appropriate framework identifier.

        Parameters
        ----------
        text:
            Lowercased user input text.

        Returns
        -------
        str
            One of ``"nist"``, ``"iso"``, ``"cmmc"``, or ``"all"``.
        """
        # Check for specific framework mentions (order matters -- check
        # most specific first to avoid false positives)
        has_nist = any(kw in text for kw in _KEYWORDS_NIST)
        has_iso = any(kw in text for kw in _KEYWORDS_ISO)
        has_cmmc = any(kw in text for kw in _KEYWORDS_CMMC)

        # If multiple frameworks mentioned, return "all"
        count = sum([has_nist, has_iso, has_cmmc])
        if count > 1 or count == 0:
            return FRAMEWORK_ALL
        if has_nist:
            return FRAMEWORK_NIST
        if has_iso:
            return FRAMEWORK_ISO
        if has_cmmc:
            return FRAMEWORK_CMMC
        return FRAMEWORK_ALL

    def _extract_category(self, text: str, framework: str) -> Optional[str]:
        """Extract a category or domain filter from user text.

        Parameters
        ----------
        text:
            Lowercased user input text.
        framework:
            The target framework identifier.

        Returns
        -------
        str or None
            Category name if detected, otherwise ``None``.
        """
        if framework == FRAMEWORK_NIST:
            nist_categories = ["govern", "identify", "protect", "detect", "respond", "recover"]
            for cat in nist_categories:
                if cat in text:
                    return cat.upper()
        elif framework == FRAMEWORK_ISO:
            iso_categories = ["organizational", "people", "physical", "technological"]
            for cat in iso_categories:
                if cat in text:
                    return cat.title()
        elif framework == FRAMEWORK_CMMC:
            cmmc_domains = ["ac", "au", "cm", "ia", "ir", "ma", "mp", "pe", "ra", "sc", "si"]
            for dom in cmmc_domains:
                # Look for domain prefix in context (e.g. "AC domain")
                if " {} ".format(dom) in " {} ".format(text):
                    return dom.upper()
        return None

    def _extract_focus_area(self, text: str) -> Optional[str]:
        """Extract a remediation focus area from user text.

        Parameters
        ----------
        text:
            Lowercased user input text.

        Returns
        -------
        str or None
            Focus area string if detected, otherwise ``None``.
        """
        focus_keywords = [
            "access control", "identity", "audit", "logging",
            "configuration", "monitoring", "incident", "recovery",
            "data protection", "encryption", "risk",
        ]
        for keyword in focus_keywords:
            if keyword in text:
                return keyword
        return None

    def _extract_control_id(self, text: str) -> Optional[str]:
        """Extract a control ID from user text.

        Looks for patterns like ``PR.AA-01``, ``A.8.5``, ``AC.L2-3.1.5``,
        etc.

        Parameters
        ----------
        text:
            User input text (any case).

        Returns
        -------
        str or None
            Extracted control ID or ``None``.
        """
        import re
        # NIST CSF pattern: XX.YY-NN
        match = re.search(r'[A-Z]{2}\.[A-Z]{2}-\d{2}', text, re.IGNORECASE)
        if match:
            return match.group(0).upper()
        # ISO 27001 pattern: A.N.N or A.NN.NN
        match = re.search(r'A\.\d{1,2}\.\d{1,2}', text, re.IGNORECASE)
        if match:
            return match.group(0)
        # CMMC pattern: XX.L2-N.N.N
        match = re.search(r'[A-Z]{2}\.L\d-\d+\.\d+\.\d+', text, re.IGNORECASE)
        if match:
            return match.group(0).upper()
        return None

    # =====================================================================
    #  Scoring and Analysis Helpers
    # =====================================================================

    def _calculate_overall_compliance_score(
        self, results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Calculate a weighted overall compliance score across frameworks.

        Each framework contributes proportionally to the number of controls
        it contains.

        Parameters
        ----------
        results:
            Dictionary of framework name to assessment result.

        Returns
        -------
        dict
            Contains ``overall_pct``, ``total_controls``, and per-framework
            percentage breakdown.
        """
        total_controls = 0
        weighted_sum = 0.0
        per_framework: Dict[str, float] = {}

        for fw_name, fw_result in results.items():
            pct = fw_result.get("compliance_pct", 0.0)
            count = fw_result.get(
                "controls_assessed",
                fw_result.get("practices_assessed", 0),
            )
            total_controls += count
            weighted_sum += pct * count
            per_framework[fw_name] = pct

        overall_pct = 0.0
        if total_controls > 0:
            overall_pct = round(weighted_sum / total_controls, 1)

        return {
            "overall_pct": overall_pct,
            "total_controls": total_controls,
            "per_framework": per_framework,
        }

    def _prioritize_gaps(self, gaps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Sort gaps by business impact and severity.

        Gaps with more cross-framework mappings are considered higher
        impact because they indicate a control deficiency that affects
        multiple compliance obligations.

        Parameters
        ----------
        gaps:
            List of enriched gap dictionaries.

        Returns
        -------
        list
            Gaps sorted by priority (highest first).
        """
        def sort_key(gap: Dict[str, Any]) -> Tuple[int, int]:
            severity = gap.get("severity", "medium")
            severity_rank = SEVERITY_ORDER.get(severity, 3)
            # Higher cross-framework count = higher priority (lower rank)
            cross_count = gap.get("cross_framework_count", 0)
            cross_rank = -cross_count  # negative so more mappings sort first
            return (severity_rank, cross_rank)

        return sorted(gaps, key=sort_key)

    def _compute_gap_risk_score(
        self, gap: Dict[str, Any], cross_framework_count: int,
    ) -> float:
        """Compute a numeric risk score for a single gap.

        Parameters
        ----------
        gap:
            Gap dictionary with severity information.
        cross_framework_count:
            Number of related controls in other frameworks.

        Returns
        -------
        float
            Risk score between 0.0 and 10.0.
        """
        severity = gap.get("severity", "medium")
        base_scores = {
            "critical": 9.0,
            "high": 7.0,
            "medium": 5.0,
            "low": 3.0,
            "informational": 1.0,
        }
        base = base_scores.get(severity, 5.0)
        # Boost for cross-framework impact (max +1.0)
        cross_boost = min(cross_framework_count * 0.1, 1.0)
        return round(min(base + cross_boost, 10.0), 1)

    def _assess_findings_impact(
        self, findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Assess how vulnerability findings affect compliance posture.

        Parameters
        ----------
        findings:
            List of vulnerability/port/misconfiguration findings.

        Returns
        -------
        dict
            Impact summary with counts by type and severity.
        """
        by_type: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        affected_hosts: set = set()

        for finding in findings:
            ftype = finding.get("type", "unknown")
            by_type[ftype] = by_type.get(ftype, 0) + 1

            severity = finding.get("severity", "MEDIUM").upper()
            by_severity[severity] = by_severity.get(severity, 0) + 1

            host = finding.get("host", "")
            if host:
                affected_hosts.add(host)

        # Map finding types to compliance impact areas
        impact_areas: List[str] = []
        if by_type.get("open_port", 0) > 0:
            impact_areas.extend(["Access Control", "Network Security", "System Hardening"])
        if by_type.get("vulnerability", 0) > 0:
            impact_areas.extend(["Vulnerability Management", "Patch Management", "Risk Assessment"])
        if by_type.get("misconfiguration", 0) > 0:
            impact_areas.extend(["Configuration Management", "Security Baseline"])

        # Deduplicate
        impact_areas = list(dict.fromkeys(impact_areas))

        return {
            "total_findings": len(findings),
            "by_type": by_type,
            "by_severity": by_severity,
            "affected_hosts": len(affected_hosts),
            "impact_areas": impact_areas,
            "compliance_risk": "HIGH" if by_severity.get("CRITICAL", 0) > 0 else (
                "MEDIUM" if by_severity.get("HIGH", 0) > 0 else "LOW"
            ),
        }

    def _generate_executive_summary(
        self, compliance_data: Dict[str, Any],
    ) -> str:
        """Generate an executive summary of compliance posture.

        Parameters
        ----------
        compliance_data:
            Dictionary of framework results from compliance mapping.

        Returns
        -------
        str
            Human-readable executive summary paragraph.
        """
        fw_names = list(compliance_data.keys())
        fw_count = len(fw_names)

        scores = []
        for fw_name, fw_result in compliance_data.items():
            pct = fw_result.get("compliance_pct", 0)
            scores.append((fw_name, pct))

        if not scores:
            return "No compliance data available for executive summary."

        avg_score = sum(s[1] for s in scores) / len(scores)
        lowest = min(scores, key=lambda x: x[1])
        highest = max(scores, key=lambda x: x[1])

        if avg_score >= 80:
            posture = "strong"
            recommendation = (
                "Continue maintaining current controls and focus on "
                "closing remaining gaps to achieve full compliance."
            )
        elif avg_score >= 60:
            posture = "moderate"
            recommendation = (
                "Prioritise remediation of critical gaps, particularly in "
                "the {} framework which has the lowest compliance score.".format(
                    lowest[0]
                )
            )
        else:
            posture = "concerning"
            recommendation = (
                "Immediate attention required. Significant compliance gaps "
                "exist across multiple frameworks. Begin with {} "
                "which requires the most remediation effort.".format(lowest[0])
            )

        summary = (
            "Compliance assessment across {count} frameworks shows a {posture} "
            "overall posture with an average score of {avg:.1f}%. "
            "{highest_fw} demonstrates the strongest compliance at {highest_pct:.1f}%, "
            "while {lowest_fw} requires the most attention at {lowest_pct:.1f}%. "
            "{recommendation}"
        ).format(
            count=fw_count,
            posture=posture,
            avg=avg_score,
            highest_fw=highest[0],
            highest_pct=highest[1],
            lowest_fw=lowest[0],
            lowest_pct=lowest[1],
            recommendation=recommendation,
        )
        return summary

    def _format_compliance_matrix(
        self, results: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Format results as a compliance matrix (framework x category).

        Parameters
        ----------
        results:
            Dictionary of framework name to assessment result.

        Returns
        -------
        dict
            Matrix with category-level compliance percentages.
        """
        matrix: Dict[str, Dict[str, Any]] = {}

        for fw_name, fw_result in results.items():
            findings = fw_result.get("findings", [])
            if not findings:
                continue

            categories: Dict[str, Dict[str, int]] = {}
            for f in findings:
                cat = f.get("category", f.get("domain", "Unknown"))
                if cat not in categories:
                    categories[cat] = {"compliant": 0, "partial": 0, "non_compliant": 0, "total": 0}
                categories[cat]["total"] += 1
                status = f.get("status", "")
                if status in ("compliant", "met"):
                    categories[cat]["compliant"] += 1
                elif status in ("partial", "partially_met"):
                    categories[cat]["partial"] += 1
                elif status in ("non_compliant", "not_met"):
                    categories[cat]["non_compliant"] += 1

            fw_matrix: Dict[str, Any] = {}
            for cat, counts in categories.items():
                total = counts["total"]
                if total > 0:
                    comp = counts["compliant"]
                    part = counts["partial"]
                    pct = round(((comp + part * 0.5) / total) * 100, 1)
                else:
                    pct = 0.0
                fw_matrix[cat] = {
                    "compliance_pct": pct,
                    "total": total,
                    "compliant": counts["compliant"],
                    "partial": counts["partial"],
                    "non_compliant": counts["non_compliant"],
                }
            matrix[fw_name] = fw_matrix

        return matrix

    def _estimate_overall_effort(
        self, remediation_plans: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Estimate aggregate effort for a set of remediation plans.

        Parameters
        ----------
        remediation_plans:
            List of individual remediation plan dictionaries.

        Returns
        -------
        dict
            Effort summary including counts by effort level and a total
            timeline estimate.
        """
        effort_counts: Dict[str, int] = {"high": 0, "medium": 0, "low": 0}
        total_steps = 0

        for plan in remediation_plans:
            effort = plan.get("estimated_effort", "medium")
            effort_counts[effort] = effort_counts.get(effort, 0) + 1
            total_steps += len(plan.get("remediation_steps", []))

        # Estimate overall timeline
        if effort_counts.get("high", 0) > 5:
            total_timeline = "6-12 months"
        elif effort_counts.get("high", 0) > 2:
            total_timeline = "3-6 months"
        elif effort_counts.get("medium", 0) > 5:
            total_timeline = "2-4 months"
        else:
            total_timeline = "1-3 months"

        return {
            "by_effort_level": effort_counts,
            "total_remediation_steps": total_steps,
            "total_plans": len(remediation_plans),
            "total_timeline": total_timeline,
        }

    def _identify_quick_wins(
        self, remediation_plans: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Identify quick-win remediation items (low or medium effort).

        Quick wins are partially compliant controls where the remaining
        effort is manageable, or medium-effort items with clear first steps.

        Parameters
        ----------
        remediation_plans:
            List of individual remediation plan dictionaries.

        Returns
        -------
        list
            List of quick-win dictionaries with control info and first step.
        """
        quick_wins: List[Dict[str, Any]] = []

        for plan in remediation_plans:
            effort = plan.get("estimated_effort", "high")
            status = plan.get("current_status", "")
            if effort in ("low", "medium") or status == "partial":
                steps = plan.get("remediation_steps", [])
                first_step = steps[0] if steps else "Review control requirements"
                # Truncate long step descriptions
                if len(first_step) > 100:
                    first_step = first_step[:97] + "..."
                quick_wins.append({
                    "control_id": plan.get("control_id", ""),
                    "control_name": plan.get("control_name", ""),
                    "framework": plan.get("framework", ""),
                    "estimated_effort": effort,
                    "estimated_timeline": plan.get("estimated_timeline", ""),
                    "first_step": first_step,
                })

        # Sort by effort (low first)
        effort_order = {"low": 0, "medium": 1, "high": 2}
        quick_wins.sort(key=lambda x: effort_order.get(x.get("estimated_effort", "high"), 2))
        return quick_wins[:10]


# =========================================================================
#  Self-Test
# =========================================================================

def _print_banner() -> None:
    """Print the self-test banner."""
    green = "\033[92m"
    cyan = "\033[96m"
    bold = "\033[1m"
    reset = "\033[0m"
    print()
    print("{}{}================================================================={}".format(bold, green, reset))
    print("{}{}  SecureMesh -- COMPLIANCE Agent Self-Test{}".format(bold, cyan, reset))
    print("{}{}  Compliance Framework Mapping & Gap Analysis{}".format(bold, cyan, reset))
    print("{}{}================================================================={}".format(bold, green, reset))
    print()


def _section(title: str) -> None:
    """Print a test section header."""
    yellow = "\033[93m"
    bold = "\033[1m"
    reset = "\033[0m"
    print()
    print("{}{}--- {} ---{}".format(bold, yellow, title, reset))
    print()


def _ok(msg: str) -> None:
    """Print a success message."""
    green = "\033[92m"
    reset = "\033[0m"
    print("  {}[PASS]{} {}".format(green, reset, msg))


def _info(msg: str) -> None:
    """Print an informational message."""
    cyan = "\033[96m"
    reset = "\033[0m"
    print("  {}[INFO]{} {}".format(cyan, reset, msg))


def _warn(msg: str) -> None:
    """Print a warning message."""
    yellow = "\033[93m"
    reset = "\033[0m"
    print("  {}[WARN]{} {}".format(yellow, reset, msg))


def _fail(msg: str) -> None:
    """Print a failure message."""
    red = "\033[91m"
    reset = "\033[0m"
    print("  {}[FAIL]{} {}".format(red, reset, msg))


def _print_json_preview(data: Any, max_lines: int = 15) -> None:
    """Print a truncated JSON preview."""
    text = json.dumps(data, indent=2, default=str)
    lines = text.split("\n")
    for line in lines[:max_lines]:
        print("    {}".format(line))
    if len(lines) > max_lines:
        remaining = len(lines) - max_lines
        print("    ... ({} more lines)".format(remaining))


def _extract_artifact_data(task: A2ATask) -> Optional[Dict[str, Any]]:
    """Extract the first data artifact from a task."""
    for artifact in task.artifacts:
        data = artifact.get_data()
        if data is not None:
            return data
    return None


if __name__ == "__main__":
    _print_banner()

    passed = 0
    failed = 0
    total_tests = 10

    # ------------------------------------------------------------------
    # Setup
    # ------------------------------------------------------------------
    _section("Setup: Creating ComplianceAgent")

    agent = ComplianceAgent()
    agent.setup_mcp()
    client = A2AClient(agent_instance=agent)

    _ok("ComplianceAgent created and MCP connected")
    _info("Agent: {}".format(agent.card.name))
    _info("Skills: {}".format(", ".join(s.id for s in agent.card.skills)))

    # ------------------------------------------------------------------
    # Test 1: Full compliance mapping (no findings -- baseline)
    # ------------------------------------------------------------------
    _section("Test 1: Full Compliance Mapping (Baseline)")

    try:
        msg = Message.text("user", "Check compliance across all frameworks")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )
        assert len(task.artifacts) >= 1, "Expected at least one artifact"

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"
        assert art_data.get("assessment_type") == "compliance_mapping"

        fw_results = art_data.get("framework_results", {})
        _ok("Compliance mapping completed successfully")
        for fw_name, fw_info in fw_results.items():
            pct = fw_info.get("compliance_pct", 0)
            _info("{}: {:.1f}% compliant".format(fw_name, pct))

        overall = art_data.get("overall_score", {})
        _info("Overall score: {:.1f}%".format(overall.get("overall_pct", 0)))
        _info("Executive summary: {}".format(
            art_data.get("executive_summary", "N/A")[:120] + "..."
        ))
        passed += 1
    except Exception as exc:
        _fail("Test 1 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 2: Compliance mapping with findings (simulating RECON output)
    # ------------------------------------------------------------------
    _section("Test 2: Compliance Mapping with Vulnerability Findings")

    try:
        findings = [
            {"type": "open_port", "port": 22, "service": "ssh", "host": "10.0.1.5"},
            {"type": "vulnerability", "cve_id": "CVE-2024-3400", "severity": "CRITICAL", "host": "10.0.1.10"},
            {"type": "open_port", "port": 3389, "service": "rdp", "host": "10.0.1.15"},
            {"type": "vulnerability", "cve_id": "CVE-2024-21762", "severity": "HIGH", "host": "10.0.1.5"},
            {"type": "misconfiguration", "detail": "Default credentials on admin panel", "severity": "CRITICAL", "host": "10.0.1.20"},
            {"type": "open_port", "port": 445, "service": "smb", "host": "10.0.1.25"},
            {"type": "vulnerability", "cve_id": "CVE-2023-44487", "severity": "HIGH", "host": "10.0.1.10"},
            {"type": "open_port", "port": 23, "service": "telnet", "host": "10.0.1.30"},
        ]

        # Build message with findings as data part
        text_part = MessagePart(kind="text", text="Map these findings to compliance frameworks")
        data_part = MessagePart(
            kind="data",
            data={"findings": findings},
            mime_type="application/json",
        )
        msg = Message(role="user", parts=[text_part, data_part])
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"

        findings_impact = art_data.get("findings_impact", {})
        _ok("Compliance mapping with findings completed")
        _info("Findings processed: {}".format(findings_impact.get("total_findings", 0)))
        _info("Findings by type: {}".format(findings_impact.get("by_type", {})))
        _info("Findings by severity: {}".format(findings_impact.get("by_severity", {})))
        _info("Affected hosts: {}".format(findings_impact.get("affected_hosts", 0)))
        _info("Compliance risk level: {}".format(findings_impact.get("compliance_risk", "N/A")))
        _info("Impact areas: {}".format(", ".join(findings_impact.get("impact_areas", []))))
        passed += 1
    except Exception as exc:
        _fail("Test 2 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 3: Gap analysis
    # ------------------------------------------------------------------
    _section("Test 3: Gap Analysis Across All Frameworks")

    try:
        msg = Message.text("user", "Generate gap analysis across all frameworks")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )
        assert len(task.artifacts) >= 1, "Expected at least one artifact"

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"
        assert art_data.get("assessment_type") == "gap_analysis"

        _ok("Gap analysis completed successfully")
        _info("Overall compliance: {:.1f}%".format(
            art_data.get("overall_compliance_pct", 0)
        ))
        _info("Critical gaps found: {}".format(art_data.get("critical_gap_count", 0)))

        # Show top prioritised gaps
        prioritised = art_data.get("prioritised_gaps", [])
        _info("Top priority gaps:")
        for gap in prioritised[:5]:
            rank = gap.get("priority_rank", "?")
            fw = gap.get("framework", "?")
            cid = gap.get("control_id", "?")
            name = gap.get("control_name", "Unknown")
            risk = gap.get("risk_score", 0)
            _info("  #{} [{}] {} - {} (risk: {})".format(rank, fw, cid, name, risk))

        passed += 1
    except Exception as exc:
        _fail("Test 3 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 4: Remediation plan
    # ------------------------------------------------------------------
    _section("Test 4: Remediation Plan for Critical Gaps")

    try:
        msg = Message.text("user", "Create remediation plan for critical gaps")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )
        assert len(task.artifacts) >= 1, "Expected at least one artifact"

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"
        assert art_data.get("assessment_type") == "remediation_plan"

        _ok("Remediation plan generated successfully")
        _info("Gaps addressed: {}".format(art_data.get("total_gaps_addressed", 0)))

        effort = art_data.get("effort_summary", {})
        _info("Effort breakdown: {}".format(effort.get("by_effort_level", {})))
        _info("Total remediation steps: {}".format(effort.get("total_remediation_steps", 0)))
        _info("Estimated timeline: {}".format(effort.get("total_timeline", "N/A")))

        # Show plans by priority
        plans_by_priority = art_data.get("plans_by_priority", {})
        for priority, plans in plans_by_priority.items():
            if plans:
                _info("{} priority: {} plans".format(priority.upper(), len(plans)))
                for p in plans[:2]:
                    cid = p.get("control_id", "?")
                    fw = p.get("framework", "?")
                    _info("  - [{}] {}: {}".format(fw, cid, p.get("control_name", "?")))

        # Show quick wins
        quick_wins = art_data.get("quick_wins", [])
        if quick_wins:
            _info("Quick wins identified: {}".format(len(quick_wins)))
            for qw in quick_wins[:3]:
                _info("  - [{}] {}: {}".format(
                    qw.get("framework", "?"),
                    qw.get("control_id", "?"),
                    qw.get("first_step", "?")[:80],
                ))

        passed += 1
    except Exception as exc:
        _fail("Test 4 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 5: Single framework check (NIST CSF PROTECT)
    # ------------------------------------------------------------------
    _section("Test 5: NIST CSF PROTECT Category Compliance")

    try:
        msg = Message.text("user", "Check NIST CSF PROTECT category compliance")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )
        assert len(task.artifacts) >= 1, "Expected at least one artifact"

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"
        assert art_data.get("assessment_type") == "framework_check"
        assert art_data.get("category_filter") == "PROTECT"

        _ok("NIST CSF PROTECT check completed")
        _info("Framework: {}".format(art_data.get("framework", "?")))
        _info("Category: {}".format(art_data.get("category_filter", "?")))
        _info("Compliance: {:.1f}%".format(art_data.get("compliance_pct", 0)))
        _info("Total controls: {}".format(art_data.get("total_controls", 0)))
        _info("Non-compliant: {}".format(art_data.get("non_compliant_count", 0)))
        _info("Partial: {}".format(art_data.get("partial_count", 0)))

        # Show non-compliant controls
        nc_controls = art_data.get("non_compliant_controls", [])
        if nc_controls:
            _info("Non-compliant PROTECT controls:")
            for ctrl in nc_controls[:5]:
                _info("  - {} ({})".format(
                    ctrl.get("control_id", "?"),
                    ctrl.get("control_name", "?"),
                ))

        passed += 1
    except Exception as exc:
        _fail("Test 5 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 6: Cross-framework mapping
    # ------------------------------------------------------------------
    _section("Test 6: Cross-Framework Control Mapping")

    try:
        # Use the MCP tool directly to verify cross-mapping
        cross_result = agent._mcp_call(
            "cross_map_frameworks",
            {"control_id": "PR.AA-01"},
        )

        assert not cross_result.get("error"), (
            "Cross-map returned error: {}".format(cross_result.get("message"))
        )
        assert cross_result.get("total_mappings", 0) > 0, "Expected at least one mapping"

        _ok("Cross-framework mapping verified for PR.AA-01")
        source = cross_result.get("source_control", {})
        _info("Source: {} ({}) - {}".format(
            source.get("control_id", "?"),
            source.get("framework", "?"),
            source.get("control_name", "?"),
        ))
        _info("Related controls found: {}".format(cross_result.get("total_mappings", 0)))

        mapped = cross_result.get("mapped_controls", [])
        for m in mapped[:5]:
            _info("  - [{fw}] {cid}: {name} (relevance: {score})".format(
                fw=m.get("framework", "?"),
                cid=m.get("control_id", "?"),
                name=m.get("control_name", "?"),
                score=m.get("relevance_score", 0),
            ))

        passed += 1
    except Exception as exc:
        _fail("Test 6 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 7: Agent Card verification
    # ------------------------------------------------------------------
    _section("Test 7: Agent Card Verification")

    try:
        card = client.get_agent_card()

        assert card.name == "COMPLIANCE", "Card name should be COMPLIANCE"
        assert card.version == "1.0.0", "Card version should be 1.0.0"
        assert len(card.skills) == 3, "Should have 3 skills"
        assert card.has_skill("compliance-map"), "Should have compliance-map skill"
        assert card.has_skill("gap-analysis"), "Should have gap-analysis skill"
        assert card.has_skill("remediation-plan"), "Should have remediation-plan skill"

        _ok("Agent Card verified")
        _info("Name: {}".format(card.name))
        _info("Description: {}".format(card.description))
        _info("Version: {}".format(card.version))
        _info("URL: {}".format(card.url))
        _info("Skills:")
        for skill in card.skills:
            tag_str = ", ".join(skill.tags)
            _info("  - {} [{}]: {}".format(skill.id, tag_str, skill.description[:60]))

        # Verify serialisation round-trip
        card_dict = card.to_dict()
        assert isinstance(card_dict, dict), "to_dict() should return dict"
        assert card_dict["name"] == "COMPLIANCE"
        _ok("Agent Card serialisation round-trip verified")

        passed += 1
    except Exception as exc:
        _fail("Test 7 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 8: ISO 27001 framework check
    # ------------------------------------------------------------------
    _section("Test 8: ISO 27001 Framework Check")

    try:
        msg = Message.text("user", "Check ISO 27001 compliance")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"
        assert "ISO" in art_data.get("framework", "")

        _ok("ISO 27001 check completed")
        _info("Compliance: {:.1f}%".format(art_data.get("compliance_pct", 0)))
        _info("Total controls: {}".format(art_data.get("total_controls", 0)))
        _info("Non-compliant: {}".format(art_data.get("non_compliant_count", 0)))
        passed += 1
    except Exception as exc:
        _fail("Test 8 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 9: CMMC framework check
    # ------------------------------------------------------------------
    _section("Test 9: CMMC Level 2 Framework Check")

    try:
        msg = Message.text("user", "Assess CMMC Level 2 compliance")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected COMPLETED, got {}".format(task.status.state)
        )

        art_data = _extract_artifact_data(task)
        assert art_data is not None, "Artifact should contain data"

        _ok("CMMC Level 2 check completed")
        _info("Compliance: {:.1f}%".format(art_data.get("compliance_pct", 0)))
        _info("Total controls: {}".format(art_data.get("total_controls", 0)))
        _info("Non-compliant: {}".format(art_data.get("non_compliant_count", 0)))
        passed += 1
    except Exception as exc:
        _fail("Test 9 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Test 10: Task state lifecycle validation
    # ------------------------------------------------------------------
    _section("Test 10: Task State Lifecycle Validation")

    try:
        msg = Message.text("user", "Check compliance across all frameworks")
        task = client.send_task(msg)

        assert task.status.state == TASK_COMPLETED, (
            "Expected terminal state COMPLETED, got {}".format(task.status.state)
        )
        assert task.is_terminal(), "Task should be in terminal state"
        assert len(task.history) >= 2, (
            "Expected at least 2 history entries (submitted->working->completed), got {}".format(
                len(task.history)
            )
        )

        # Verify state transitions
        states_seen = [h.state for h in task.history] + [task.status.state]
        _ok("Task lifecycle validated")
        _info("State transitions: {}".format(" -> ".join(states_seen)))
        _info("Task ID: {}".format(task.id))
        _info("Context ID: {}".format(task.context_id))
        _info("Messages: {}".format(len(task.messages)))
        _info("Artifacts: {}".format(len(task.artifacts)))
        _info("History entries: {}".format(len(task.history)))

        # Verify task retrieval
        retrieved = client.get_task(task.id)
        assert retrieved.id == task.id, "Retrieved task ID should match"
        assert retrieved.status.state == task.status.state, "Retrieved state should match"
        _ok("Task retrieval verified")

        passed += 1
    except Exception as exc:
        _fail("Test 10 failed: {}".format(exc))
        failed += 1

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    _section("Test Summary")

    green = "\033[92m"
    red = "\033[91m"
    cyan = "\033[96m"
    bold = "\033[1m"
    reset = "\033[0m"

    print()
    print("  {}{}Results: {}/{} tests passed{}".format(
        bold, green if failed == 0 else red,
        passed, passed + failed, reset,
    ))
    if failed > 0:
        print("  {}{}  {} test(s) FAILED{}".format(bold, red, failed, reset))
    else:
        print("  {}{}  All tests passed!{}".format(bold, green, reset))
    print()
    print("  {}Agent: {}{}".format(cyan, agent.card.name, reset))
    print("  {}Skills: {}{}".format(cyan, len(agent.card.skills), reset))
    print("  {}MCP Servers: {}{}".format(cyan, len(agent._mcp_clients), reset))
    print()
    print("{}{}================================================================={}".format(
        bold, green, reset,
    ))
    print("{}{}  COMPLIANCE Agent Self-Test Complete{}".format(bold, cyan, reset))
    print("{}{}================================================================={}".format(
        bold, green, reset,
    ))
    print()
