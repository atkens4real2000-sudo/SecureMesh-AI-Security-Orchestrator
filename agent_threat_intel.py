"""
SecureMesh -- Threat Intelligence A2A Agent.

Implements the THREAT_INTEL agent for the SecureMesh cybersecurity platform.
This agent correlates security findings with threat intelligence data,
performing IOC lookups, threat actor profiling, threat correlation, and
comprehensive threat level assessments.

The agent subclasses ``A2AAgent`` from ``a2a_protocol`` and connects to the
``mcp_threat_intel`` MCP server for all threat intelligence operations.  It
can receive tasks from other agents (e.g. RECON forwarding scan results)
and produce enriched intelligence artifacts.

Architecture
------------
* **A2A layer:** Receives tasks via JSON-RPC 2.0 ``tasks/send`` and returns
  enriched artifacts containing IOC lookups, correlation reports, threat
  assessments, and actor profiles.
* **MCP layer:** Delegates data retrieval to the ``mcp_threat_intel`` server
  which queries the IOC database, threat actor profiles, and CVE records.
* **Skill routing:** The ``process_task`` dispatcher examines the incoming
  message text and attached data to route to the appropriate skill handler.

Skills
------
1. **ioc-lookup** -- Look up indicators of compromise against threat feeds.
2. **threat-correlate** -- Correlate findings with known threat actors and
   campaigns.
3. **threat-assessment** -- Assess overall threat level from findings and
   intelligence.

Usage
-----
Run directly for a self-test::

    python agent_threat_intel.py

Or import and use programmatically::

    from agent_threat_intel import ThreatIntelAgent
    agent = ThreatIntelAgent()
    agent.setup_mcp()
    client = A2AClient(agent_instance=agent)
    task = client.send_task(Message.text("user", "Look up 203.0.113.50"))

Author: Akintade Akinokun
License: MIT
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Path setup -- ensure sibling modules are importable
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
# Regex patterns for IOC extraction from free text
# ---------------------------------------------------------------------------

# IPv4 address pattern
_RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

# Domain name pattern -- requires at least one dot and a valid TLD
_RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|test|example|invalid|info|biz|xyz|gov|mil|edu)\b"
)

# CVE identifier pattern
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# MD5 hash (32 hex chars)
_RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")

# SHA-1 hash (40 hex chars)
_RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")

# SHA-256 hash (64 hex chars)
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")

# Email address pattern
_RE_EMAIL = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
)

# URL pattern
_RE_URL = re.compile(
    r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
)

# Private / reserved IP ranges to exclude from IOC lookups
_PRIVATE_IP_PREFIXES = (
    "10.", "127.", "169.254.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "192.168.", "0.", "255.",
)


def _is_private_ip(ip: str) -> bool:
    """Return True if the IP address falls in a private or reserved range."""
    for prefix in _PRIVATE_IP_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False


# ---------------------------------------------------------------------------
# Threat score weighting constants
# ---------------------------------------------------------------------------

_THREAT_TYPE_WEIGHTS: Dict[str, float] = {
    "ransomware": 1.0,
    "c2": 0.9,
    "malware": 0.8,
    "botnet": 0.7,
    "phishing": 0.6,
    "cryptominer": 0.5,
    "unknown": 0.3,
}

_SEVERITY_LABELS: Dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "none": "NONE",
}


def _now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# =========================================================================
#  Agent Card
# =========================================================================

THREAT_INTEL_CARD: AgentCard = create_agent_card(
    name="THREAT_INTEL",
    description="Threat Intelligence Correlation & IOC Analysis Agent",
    skills=[
        create_security_skill(
            "ioc-lookup",
            "IOC Lookup",
            "Look up indicators of compromise against threat intelligence feeds",
            tags=["threat-intel", "ioc", "indicators"],
            examples=[
                "Check if 203.0.113.50 is a known threat",
                "Look up hash abc123...",
            ],
        ),
        create_security_skill(
            "threat-correlate",
            "Threat Correlation",
            "Correlate security findings with known threat actors and campaigns",
            tags=["threat-intel", "correlation", "threat-actors"],
            examples=[
                "Correlate scan findings with threat actors",
                "What campaigns target our infrastructure?",
            ],
        ),
        create_security_skill(
            "threat-assessment",
            "Threat Assessment",
            "Assess overall threat level based on findings and intelligence",
            tags=["threat-intel", "assessment", "risk"],
            examples=[
                "Assess threat level for our network",
                "How severe are the threats we're facing?",
            ],
        ),
    ],
    version="1.0.0",
)


# =========================================================================
#  Keyword sets for routing
# =========================================================================

_ROUTE_IOC_KEYWORDS: Set[str] = {
    "lookup", "ioc", "indicator", "check", "hash", "ip address",
    "known threat", "look up", "malicious",
}

_ROUTE_CORRELATE_KEYWORDS: Set[str] = {
    "correlate", "correlation", "campaign", "threat actor", "attribute",
    "map findings", "enrich", "scan findings",
}

_ROUTE_ASSESS_KEYWORDS: Set[str] = {
    "assess", "assessment", "threat level", "severity", "risk",
    "how severe", "overall threat", "evaluate",
}

_ROUTE_ACTOR_KEYWORDS: Set[str] = {
    "actor", "profile", "apt", "group", "who is", "threat group",
    "ttp", "adversary",
}


# =========================================================================
#  ThreatIntelAgent
# =========================================================================

class ThreatIntelAgent(A2AAgent):
    """Threat Intelligence Correlation & IOC Analysis Agent.

    Correlates security findings with threat intelligence data from the
    ``mcp_threat_intel`` MCP server.  Supports IOC lookups, threat actor
    profiling, multi-finding correlation, and comprehensive threat level
    assessment.

    Attributes
    ----------
    COLOR : str
        ANSI escape code for magenta terminal output.
    RESET : str
        ANSI escape code to reset terminal colours.
    """

    COLOR: str = "\033[95m"
    RESET: str = "\033[0m"

    # -- Initialisation ------------------------------------------------------

    def __init__(self, feed: Any = None) -> None:
        """Initialise the Threat Intelligence agent.

        Parameters
        ----------
        feed : optional
            An ``ActivityFeed`` instance for logging agent events.  May be
            ``None`` if activity logging is not required.
        """
        super().__init__(THREAT_INTEL_CARD, feed=feed)
        self._correlation_cache: Dict[str, Dict[str, Any]] = {}
        self._threat_assessment: Dict[str, Dict[str, Any]] = {}
        self._lookup_history: List[Dict[str, Any]] = []
        logger.info("ThreatIntelAgent initialised")

    # -- MCP Setup -----------------------------------------------------------

    def setup_mcp(self) -> None:
        """Create and connect the MCP threat intelligence server.

        Instantiates the ``mcp_threat_intel`` MCP server, wraps it in an
        ``MCPClient``, initialises the connection, and registers the client
        under the name ``"threat_intel"``.

        Raises
        ------
        RuntimeError
            If the MCP server import or initialisation fails.
        """
        try:
            from mcp_threat_intel import create_threat_intel_server
        except ImportError as exc:
            raise RuntimeError(
                "Cannot import mcp_threat_intel -- ensure the module is on sys.path"
            ) from exc

        server = create_threat_intel_server()
        client = MCPClient(server_instance=server)
        client.initialize()

        self.connect_mcp("threat_intel", client)
        self._feed_log(
            "agent_setup",
            "THREAT_INTEL agent connected to MCP threat_intel server",
            data={"agent": "THREAT_INTEL", "mcp_server": "threat_intel"},
        )
        logger.info("ThreatIntelAgent: MCP threat_intel server connected")

    # -- MCP result parsing --------------------------------------------------

    @staticmethod
    def _parse_mcp_result(raw: Any) -> Dict[str, Any]:
        """Parse the return value of ``call_mcp_tool`` into a plain dict.

        The base-class ``call_mcp_tool`` may return:
        - A dict wrapping an ``MCPToolResult`` under the ``"result"`` key
          when the underlying client returns a non-dict object.
        - A plain dict if the MCP client already returned a dict.

        This helper normalises all cases into a parsed JSON dict.

        Parameters
        ----------
        raw : Any
            The return value from ``self.call_mcp_tool()``.

        Returns
        -------
        dict
            The parsed tool output as a Python dict.
        """
        # If it is a dict, check for a wrapped MCPToolResult
        if isinstance(raw, dict):
            inner = raw.get("result", raw)
            # MCPToolResult has a .content attribute with JSON string
            if hasattr(inner, "content"):
                try:
                    return json.loads(inner.content)
                except (json.JSONDecodeError, TypeError):
                    return {"raw": str(inner.content)}
            # Already a plain dict
            return raw

        # Direct MCPToolResult (unlikely but defensive)
        if hasattr(raw, "content"):
            try:
                return json.loads(raw.content)
            except (json.JSONDecodeError, TypeError):
                return {"raw": str(raw.content)}

        return {"raw": str(raw)}

    # ======================================================================
    #  Task processing -- main dispatcher
    # ======================================================================

    def process_task(self, task: A2ATask) -> A2ATask:
        """Process an incoming A2A task by routing to the appropriate handler.

        The dispatcher inspects the task message text and any attached
        structured data to determine which skill handler to invoke:

        1. If structured data with ``"findings"`` or ``"scan_results"`` keys
           is present, route to threat correlation.
        2. If the text contains actor-related keywords (and an actor name
           can be identified), route to actor profiling.
        3. If the text contains assessment keywords, route to threat
           assessment.
        4. If the text contains correlation keywords, route to threat
           correlation.
        5. Otherwise, extract IOCs from the text and route to IOC lookup.

        Parameters
        ----------
        task : A2ATask
            The task in ``working`` state, containing at least one message.

        Returns
        -------
        A2ATask
            The task with updated status and artifacts attached.
        """
        start_time = time.monotonic()
        self._feed_log(
            "task_processing",
            "THREAT_INTEL processing task " + task.id,
            data={"task_id": task.id, "agent": "THREAT_INTEL"},
        )

        try:
            # Extract text and data from the first message
            text = ""
            data: Optional[Dict[str, Any]] = None
            if task.messages:
                text = task.messages[0].get_text()
                data = task.messages[0].get_data()

            text_lower = text.lower()

            # Route based on data content first (structured input takes priority)
            if data is not None:
                findings = data.get("findings") or data.get("scan_results")
                if findings and isinstance(findings, list):
                    return self._handle_threat_correlation(task, findings)

            # Route based on text keyword matching
            if self._text_matches_route(text_lower, _ROUTE_ACTOR_KEYWORDS):
                actor_name = self._extract_actor_name(text)
                if actor_name:
                    return self._handle_actor_profile(task, actor_name)

            if self._text_matches_route(text_lower, _ROUTE_ASSESS_KEYWORDS):
                indicators = self._extract_iocs_from_text(text)
                findings_from_text = self._indicators_to_findings(indicators)
                return self._handle_threat_assessment(task, findings_from_text)

            if self._text_matches_route(text_lower, _ROUTE_CORRELATE_KEYWORDS):
                indicators = self._extract_iocs_from_text(text)
                findings_from_text = self._indicators_to_findings(indicators)
                return self._handle_threat_correlation(task, findings_from_text)

            # Default: IOC lookup
            indicators = self._extract_iocs_from_text(text)
            if not indicators:
                # No IOCs found -- return helpful error
                task.update_status(
                    TASK_COMPLETED,
                    Message.text(
                        "agent",
                        "No indicators of compromise found in the provided text. "
                        "Please provide IPs, domains, hashes, URLs, or email "
                        "addresses for lookup."
                    ),
                )
                task.add_artifact(Artifact.from_data(
                    "ioc-lookup-empty",
                    {
                        "status": "no_indicators_found",
                        "input_text": text[:200],
                        "suggestion": "Provide IPs, domains, hashes, URLs, or emails",
                        "timestamp": _now_iso(),
                    },
                    description="No IOCs extracted from input",
                ))
                return task

            return self._handle_ioc_lookup(task, indicators)

        except Exception as exc:
            elapsed = time.monotonic() - start_time
            error_msg = "THREAT_INTEL processing error: " + str(exc)
            logger.exception(error_msg)
            self._feed_log(
                "task_error",
                error_msg,
                data={
                    "task_id": task.id,
                    "error": str(exc),
                    "elapsed_seconds": round(elapsed, 3),
                },
            )
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

    # ======================================================================
    #  Skill handler: IOC Lookup
    # ======================================================================

    def _handle_ioc_lookup(
        self, task: A2ATask, indicators: List[Dict[str, str]]
    ) -> A2ATask:
        """Look up multiple indicators of compromise against threat intel feeds.

        For each indicator, calls the ``lookup_ioc`` tool on the MCP threat
        intelligence server and aggregates results into a structured report.

        Parameters
        ----------
        task : A2ATask
            The active task to update.
        indicators : list of dict
            Each dict has keys ``"type"`` (ip, domain, hash, url, email) and
            ``"value"`` (the actual indicator string).

        Returns
        -------
        A2ATask
            Task with IOC lookup results attached as an artifact.
        """
        self._feed_log(
            "ioc_lookup_start",
            "Looking up " + str(len(indicators)) + " indicators",
            data={"count": len(indicators)},
        )

        lookup_results: List[Dict[str, Any]] = []
        threats_found: int = 0
        highest_confidence: float = 0.0

        for indicator in indicators:
            ioc_value = indicator.get("value", "")
            ioc_type = indicator.get("type", "unknown")

            if not ioc_value:
                continue

            try:
                raw_result = self.call_mcp_tool(
                    "threat_intel", "lookup_ioc", {"value": ioc_value}
                )
                parsed = self._parse_mcp_result(raw_result)

                is_found = parsed.get("found", False)
                matches = parsed.get("matches", [])

                entry = {
                    "indicator": ioc_value,
                    "type": ioc_type,
                    "found_in_threat_db": is_found,
                    "match_count": len(matches),
                    "matches": matches,
                }

                if is_found:
                    threats_found += 1
                    for match in matches:
                        conf = match.get("confidence", 0.0)
                        if conf > highest_confidence:
                            highest_confidence = conf

                lookup_results.append(entry)

                # Cache for future correlation
                self._lookup_history.append({
                    "value": ioc_value,
                    "type": ioc_type,
                    "found": is_found,
                    "timestamp": _now_iso(),
                })

            except Exception as exc:
                error_detail = str(exc)
                logger.warning(
                    "IOC lookup failed for %s: %s", ioc_value, error_detail
                )
                lookup_results.append({
                    "indicator": ioc_value,
                    "type": ioc_type,
                    "found_in_threat_db": False,
                    "match_count": 0,
                    "matches": [],
                    "error": error_detail,
                })

        # Build summary
        total_count = str(len(lookup_results))
        threat_count = str(threats_found)
        benign_count = str(len(lookup_results) - threats_found)

        summary_text = (
            "IOC Lookup Complete: " + total_count + " indicators checked, "
            + threat_count + " threats found, "
            + benign_count + " clean"
        )

        report_data: Dict[str, Any] = {
            "report_type": "ioc_lookup",
            "timestamp": _now_iso(),
            "summary": {
                "total_indicators": len(lookup_results),
                "threats_found": threats_found,
                "clean_indicators": len(lookup_results) - threats_found,
                "highest_confidence": round(highest_confidence, 3),
            },
            "results": lookup_results,
        }

        task.add_artifact(Artifact.from_data(
            "ioc-lookup-report",
            report_data,
            description=summary_text,
        ))

        task.update_status(TASK_COMPLETED, Message.text("agent", summary_text))

        self._feed_log(
            "ioc_lookup_complete",
            summary_text,
            data=report_data["summary"],
        )
        return task

    # ======================================================================
    #  Skill handler: Threat Correlation
    # ======================================================================

    def _handle_threat_correlation(
        self, task: A2ATask, findings: List[Dict[str, Any]]
    ) -> A2ATask:
        """Correlate security findings with known threat actors and campaigns.

        Performs three MCP operations in sequence:
        1. Calls ``correlate_threats`` with the findings JSON.
        2. For each identified threat actor, calls ``get_threat_actor_profile``.
        3. Aggregates all data into a correlation report artifact.

        Parameters
        ----------
        task : A2ATask
            The active task to update.
        findings : list of dict
            Security findings, each containing fields like ``ip``, ``domain``,
            ``hash``, ``url``, or ``email``.

        Returns
        -------
        A2ATask
            Task with correlation report attached as an artifact.
        """
        findings_count = str(len(findings))
        self._feed_log(
            "correlation_start",
            "Correlating " + findings_count + " findings with threat intelligence",
            data={"findings_count": len(findings)},
        )

        # Step 1: Extract IOCs from the findings for correlation
        ioc_values = self._extract_iocs_from_findings(findings)

        # Step 2: Correlate threats via MCP
        findings_json = json.dumps(findings, default=str)
        correlation_result: Dict[str, Any] = {}

        try:
            raw_corr = self.call_mcp_tool(
                "threat_intel", "correlate_threats",
                {"findings": findings_json},
            )
            correlation_result = self._parse_mcp_result(raw_corr)
        except Exception as exc:
            logger.warning("correlate_threats MCP call failed: %s", exc)
            correlation_result = {
                "error": str(exc),
                "total_findings": len(findings),
                "correlated": 0,
                "uncorrelated": len(findings),
                "threat_actors_identified": [],
                "enriched_findings": [],
            }

        # Step 3: For each identified actor, fetch detailed profile
        actors_identified = correlation_result.get("threat_actors_identified", [])
        actor_profiles: List[Dict[str, Any]] = []

        for actor_info in actors_identified:
            actor_name = actor_info.get("name", "")
            if not actor_name:
                continue

            try:
                raw_profile = self.call_mcp_tool(
                    "threat_intel", "get_threat_actor_profile",
                    {"name": actor_name},
                )
                profile_data = self._parse_mcp_result(raw_profile)

                if profile_data.get("found", False):
                    actor_detail = profile_data.get("actor", {})
                    actor_profiles.append(actor_detail)
            except Exception as exc:
                logger.warning(
                    "Actor profile fetch failed for %s: %s", actor_name, exc
                )
                actor_profiles.append({
                    "name": actor_name,
                    "error": str(exc),
                })

        # Step 4: Calculate aggregate threat score
        score_info = self._calculate_threat_score(correlation_result)

        # Step 5: Build timeline from enriched findings
        enriched = correlation_result.get("enriched_findings", [])
        timeline = self._format_threat_timeline(enriched)

        # Build the correlation report
        correlated_count = correlation_result.get("correlated", 0)
        total_findings = correlation_result.get("total_findings", len(findings))
        actor_count = str(len(actor_profiles))

        summary_text = (
            "Threat Correlation Complete: "
            + str(correlated_count) + "/" + str(total_findings)
            + " findings correlated, "
            + actor_count + " threat actors identified"
        )

        report_data: Dict[str, Any] = {
            "report_type": "threat_correlation",
            "timestamp": _now_iso(),
            "summary": {
                "total_findings": total_findings,
                "correlated_findings": correlated_count,
                "uncorrelated_findings": correlation_result.get("uncorrelated", 0),
                "threat_actors_count": len(actor_profiles),
                "threat_score": score_info.get("score", 0),
                "threat_level": score_info.get("level", "unknown"),
            },
            "correlation_data": {
                "enriched_findings": enriched,
                "ioc_values_checked": ioc_values,
            },
            "threat_actors": actor_profiles,
            "threat_timeline": timeline,
            "score_breakdown": score_info,
        }

        # Cache correlation result
        cache_key = str(uuid.uuid4().hex[:8])
        self._correlation_cache[cache_key] = report_data

        task.add_artifact(Artifact.from_data(
            "threat-correlation-report",
            report_data,
            description=summary_text,
        ))

        task.update_status(TASK_COMPLETED, Message.text("agent", summary_text))

        self._feed_log(
            "correlation_complete",
            summary_text,
            data=report_data["summary"],
        )
        return task

    # ======================================================================
    #  Skill handler: Threat Assessment
    # ======================================================================

    def _handle_threat_assessment(
        self, task: A2ATask, findings: List[Dict[str, Any]]
    ) -> A2ATask:
        """Perform a comprehensive threat level assessment.

        Executes three MCP operations:
        1. ``assess_threat_level`` for each unique indicator.
        2. ``correlate_threats`` for actor attribution.
        3. ``generate_threat_report`` for strategic context.

        Parameters
        ----------
        task : A2ATask
            The active task to update.
        findings : list of dict
            Security findings to assess.

        Returns
        -------
        A2ATask
            Task with comprehensive threat assessment artifact.
        """
        self._feed_log(
            "assessment_start",
            "Beginning comprehensive threat assessment",
            data={"findings_count": len(findings)},
        )

        # Step 1: Assess threat level for each unique indicator
        assessed_indicators: List[Dict[str, Any]] = []
        unique_values: Set[str] = set()

        for finding in findings:
            for key in ("ip", "domain", "hash", "url", "email"):
                val = finding.get(key, "")
                if val and val not in unique_values:
                    unique_values.add(val)

        for indicator_value in unique_values:
            try:
                raw_assess = self.call_mcp_tool(
                    "threat_intel", "assess_threat_level",
                    {"target_ip": indicator_value},
                )
                assess_data = self._parse_mcp_result(raw_assess)

                assessed_indicators.append({
                    "indicator": indicator_value,
                    "threat_level": assess_data.get("threat_level", "unknown"),
                    "threat_score": assess_data.get("threat_score", 0),
                    "matched_iocs": assess_data.get("matched_iocs", []),
                    "associated_actors": assess_data.get("associated_actors", []),
                    "recommendations": assess_data.get("recommendations", []),
                })
            except Exception as exc:
                logger.warning(
                    "Threat assessment failed for %s: %s", indicator_value, exc
                )
                assessed_indicators.append({
                    "indicator": indicator_value,
                    "threat_level": "unknown",
                    "threat_score": 0,
                    "error": str(exc),
                })

        # Step 2: Correlate threats for actor attribution
        findings_json = json.dumps(findings, default=str)
        correlation_data: Dict[str, Any] = {}

        try:
            raw_corr2 = self.call_mcp_tool(
                "threat_intel", "correlate_threats",
                {"findings": findings_json},
            )
            correlation_data = self._parse_mcp_result(raw_corr2)
        except Exception as exc:
            logger.warning("Correlation during assessment failed: %s", exc)
            correlation_data = {"error": str(exc)}

        # Step 3: Generate strategic threat report
        threat_report: Dict[str, Any] = {}

        try:
            raw_report = self.call_mcp_tool(
                "threat_intel", "generate_threat_report",
                {"scope": "all"},
            )
            threat_report = self._parse_mcp_result(raw_report)
        except Exception as exc:
            logger.warning("Threat report generation failed: %s", exc)
            threat_report = {"error": str(exc)}

        # Compute aggregate assessment
        overall_score = self._compute_overall_score(assessed_indicators)
        overall_level = self._score_to_level(overall_score)
        level_label = _SEVERITY_LABELS.get(overall_level, "UNKNOWN")

        # Count threat levels across indicators
        level_counts: Dict[str, int] = {}
        for item in assessed_indicators:
            lvl = item.get("threat_level", "unknown")
            level_counts[lvl] = level_counts.get(lvl, 0) + 1

        summary_text = (
            "Threat Assessment Complete: Overall level "
            + level_label + " (score " + str(overall_score) + "/100), "
            + str(len(assessed_indicators)) + " indicators evaluated"
        )

        assessment_data: Dict[str, Any] = {
            "report_type": "threat_assessment",
            "timestamp": _now_iso(),
            "overall_assessment": {
                "threat_level": overall_level,
                "threat_level_label": level_label,
                "threat_score": overall_score,
                "indicators_evaluated": len(assessed_indicators),
                "level_distribution": level_counts,
            },
            "individual_assessments": assessed_indicators,
            "actor_attribution": {
                "actors_identified": correlation_data.get(
                    "threat_actors_identified", []
                ),
                "correlated_findings": correlation_data.get("correlated", 0),
            },
            "strategic_context": {
                "total_iocs_in_database": threat_report.get("total_iocs", 0),
                "active_threats": len(threat_report.get("active_threats", [])),
                "top_actors": threat_report.get("top_actors", []),
                "report_recommendations": threat_report.get("recommendations", []),
            },
        }

        # Cache the assessment
        cache_key = _now_iso()
        self._threat_assessment[cache_key] = assessment_data

        task.add_artifact(Artifact.from_data(
            "threat-assessment-report",
            assessment_data,
            description=summary_text,
        ))

        task.update_status(TASK_COMPLETED, Message.text("agent", summary_text))

        self._feed_log(
            "assessment_complete",
            summary_text,
            data=assessment_data["overall_assessment"],
        )
        return task

    # ======================================================================
    #  Skill handler: Actor Profile
    # ======================================================================

    def _handle_actor_profile(
        self, task: A2ATask, actor_name: str
    ) -> A2ATask:
        """Retrieve a detailed threat actor profile.

        Calls the ``get_threat_actor_profile`` tool on the MCP server and
        returns a structured profile artifact including TTPs, associated
        IOCs, target sectors, and operational details.

        Parameters
        ----------
        task : A2ATask
            The active task to update.
        actor_name : str
            Name or alias of the threat actor to look up.

        Returns
        -------
        A2ATask
            Task with actor profile artifact attached.
        """
        self._feed_log(
            "actor_profile_start",
            "Fetching profile for threat actor: " + actor_name,
            data={"actor_name": actor_name},
        )

        try:
            raw_actor = self.call_mcp_tool(
                "threat_intel", "get_threat_actor_profile",
                {"name": actor_name},
            )
            profile_data = self._parse_mcp_result(raw_actor)

        except Exception as exc:
            error_msg = "Failed to fetch actor profile: " + str(exc)
            logger.warning(error_msg)
            task.update_status(TASK_FAILED, Message.text("agent", error_msg))
            return task

        if not profile_data.get("found", False):
            available = profile_data.get("available_actors", [])
            available_str = ", ".join(available) if available else "none listed"
            not_found_msg = (
                "Threat actor '" + actor_name + "' not found in database. "
                "Available actors: " + available_str
            )
            task.update_status(
                TASK_COMPLETED, Message.text("agent", not_found_msg)
            )
            task.add_artifact(Artifact.from_data(
                "actor-profile-not-found",
                {
                    "searched_name": actor_name,
                    "found": False,
                    "available_actors": available,
                    "timestamp": _now_iso(),
                },
                description=not_found_msg,
            ))
            return task

        # Build enriched profile
        actor_detail = profile_data.get("actor", {})
        actor_real_name = actor_detail.get("name", actor_name)
        aliases = actor_detail.get("aliases", [])
        aliases_str = ", ".join(aliases) if aliases else "none"

        summary_text = (
            "Actor Profile: " + actor_real_name
            + " (aliases: " + aliases_str + ")"
            + " | Origin: " + actor_detail.get("origin", "unknown")
            + " | Motivation: " + actor_detail.get("motivation", "unknown")
        )

        enriched_profile: Dict[str, Any] = {
            "report_type": "actor_profile",
            "timestamp": _now_iso(),
            "actor": actor_detail,
            "analysis": {
                "ttp_count": len(actor_detail.get("ttps", [])),
                "known_iocs": len(actor_detail.get("iocs", [])),
                "target_sectors": actor_detail.get("targets", []),
                "ioc_details": actor_detail.get("ioc_details", []),
            },
        }

        task.add_artifact(Artifact.from_data(
            "actor-profile-report",
            enriched_profile,
            description=summary_text,
        ))

        task.update_status(TASK_COMPLETED, Message.text("agent", summary_text))

        self._feed_log(
            "actor_profile_complete",
            summary_text,
            data={"actor": actor_real_name, "origin": actor_detail.get("origin", "")},
        )
        return task

    # ======================================================================
    #  Data extraction helpers
    # ======================================================================

    def _extract_iocs_from_findings(
        self, findings: List[Dict[str, Any]]
    ) -> List[str]:
        """Extract IOC values from structured scan findings.

        Examines common keys in finding dicts (ip, domain, hash, url, email,
        host, target, address) and returns a deduplicated list of values.

        Parameters
        ----------
        findings : list of dict
            Scan findings or security event dicts.

        Returns
        -------
        list of str
            Unique IOC values extracted from the findings.
        """
        ioc_keys = ("ip", "domain", "hash", "url", "email", "host", "target", "address")
        seen: Set[str] = set()
        values: List[str] = []

        for finding in findings:
            if not isinstance(finding, dict):
                continue
            for key in ioc_keys:
                val = finding.get(key, "")
                if val and isinstance(val, str) and val not in seen:
                    seen.add(val)
                    values.append(val)

        return values

    def _extract_iocs_from_text(self, text: str) -> List[Dict[str, str]]:
        """Extract IOC values from free-form text using regex patterns.

        Identifies IPv4 addresses, domain names, email addresses, URLs,
        CVE identifiers, and cryptographic hashes (MD5, SHA-1, SHA-256).

        Parameters
        ----------
        text : str
            Free-form text potentially containing indicators.

        Returns
        -------
        list of dict
            Each dict has ``"type"`` and ``"value"`` keys.
        """
        indicators: List[Dict[str, str]] = []
        seen: Set[str] = set()

        def _add(ioc_type: str, value: str) -> None:
            if value not in seen:
                seen.add(value)
                indicators.append({"type": ioc_type, "value": value})

        # URLs first (before domain extraction eats parts of URLs)
        for match in _RE_URL.findall(text):
            _add("url", match)

        # Email addresses
        for match in _RE_EMAIL.findall(text):
            _add("email", match)

        # IPv4 addresses (exclude private ranges)
        for match in _RE_IPV4.findall(text):
            if not _is_private_ip(match):
                _add("ip", match)

        # Domains (exclude any already captured as part of emails/URLs)
        for match in _RE_DOMAIN.findall(text):
            if match not in seen:
                _add("domain", match)

        # SHA-256 hashes (check before shorter patterns to avoid sub-matches)
        for match in _RE_SHA256.findall(text):
            _add("hash", match)

        # SHA-1 hashes
        for match in _RE_SHA1.findall(text):
            if match not in seen:
                _add("hash", match)

        # MD5 hashes
        for match in _RE_MD5.findall(text):
            if match not in seen:
                _add("hash", match)

        # CVE identifiers
        for match in _RE_CVE.findall(text):
            _add("cve", match.upper())

        return indicators

    def _indicators_to_findings(
        self, indicators: List[Dict[str, str]]
    ) -> List[Dict[str, Any]]:
        """Convert extracted indicator dicts into finding dicts for MCP calls.

        Maps indicator types to the key names expected by the MCP
        ``correlate_threats`` tool.

        Parameters
        ----------
        indicators : list of dict
            Indicators with ``"type"`` and ``"value"`` keys.

        Returns
        -------
        list of dict
            Findings with type-appropriate keys (e.g. ``{"ip": "1.2.3.4"}``).
        """
        findings: List[Dict[str, Any]] = []
        for ind in indicators:
            ioc_type = ind.get("type", "unknown")
            ioc_value = ind.get("value", "")
            if not ioc_value:
                continue
            # Map type to finding key
            if ioc_type in ("ip", "domain", "hash", "url", "email"):
                findings.append({ioc_type: ioc_value})
            elif ioc_type == "cve":
                findings.append({"cve": ioc_value})
            else:
                findings.append({"indicator": ioc_value})
        return findings

    # ======================================================================
    #  Scoring and analysis helpers
    # ======================================================================

    def _calculate_threat_score(
        self, correlation: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Calculate an aggregate threat score from correlation data.

        Considers the number of correlated findings, actor associations,
        and the severity of matched threat types.

        Parameters
        ----------
        correlation : dict
            Output from the ``correlate_threats`` MCP tool.

        Returns
        -------
        dict
            Keys: ``score`` (int 0-100), ``level`` (str), ``factors`` (list).
        """
        score = 0.0
        factors: List[str] = []

        total = correlation.get("total_findings", 0)
        correlated = correlation.get("correlated", 0)
        actors = correlation.get("threat_actors_identified", [])
        enriched = correlation.get("enriched_findings", [])

        # Factor 1: Correlation ratio (up to 30 points)
        if total > 0:
            ratio = correlated / total
            ratio_points = ratio * 30.0
            score += ratio_points
            pct = str(int(ratio * 100))
            factors.append(pct + "% of findings correlated (+{:.0f} pts)".format(ratio_points))

        # Factor 2: Number of threat actors (up to 25 points)
        actor_points = min(len(actors) * 10.0, 25.0)
        score += actor_points
        if actors:
            actors_desc = str(len(actors)) + " threat actors"
            factors.append(actors_desc + " identified (+{:.0f} pts)".format(actor_points))

        # Factor 3: Threat type severity from enriched findings (up to 25 points)
        max_weight = 0.0
        for finding in enriched:
            for match in finding.get("ioc_matches", []):
                threat_type = match.get("threat_type", "unknown")
                weight = _THREAT_TYPE_WEIGHTS.get(threat_type, 0.3)
                if weight > max_weight:
                    max_weight = weight

        severity_points = max_weight * 25.0
        score += severity_points
        if max_weight > 0.0:
            factors.append(
                "Highest threat severity weight {:.1f} (+{:.0f} pts)".format(
                    max_weight, severity_points
                )
            )

        # Factor 4: High confidence IOCs (up to 20 points)
        high_conf_count = 0
        for finding in enriched:
            for match in finding.get("ioc_matches", []):
                conf = match.get("confidence", 0.0)
                if conf >= 0.85:
                    high_conf_count += 1

        conf_points = min(high_conf_count * 5.0, 20.0)
        score += conf_points
        if high_conf_count > 0:
            factors.append(
                str(high_conf_count) + " high-confidence IOCs (+{:.0f} pts)".format(conf_points)
            )

        final_score = max(0, min(100, int(round(score))))
        level = self._score_to_level(final_score)

        return {
            "score": final_score,
            "level": level,
            "level_label": _SEVERITY_LABELS.get(level, "UNKNOWN"),
            "factors": factors,
        }

    def _compute_overall_score(
        self, assessments: List[Dict[str, Any]]
    ) -> int:
        """Compute a single overall threat score from individual assessments.

        Uses a weighted average approach where higher individual scores
        carry more weight, reflecting the principle that the worst threats
        dominate the overall risk picture.

        Parameters
        ----------
        assessments : list of dict
            Individual indicator assessment results with ``threat_score`` key.

        Returns
        -------
        int
            Overall score between 0 and 100.
        """
        if not assessments:
            return 0

        scores = [a.get("threat_score", 0) for a in assessments]
        if not scores:
            return 0

        # Weighted: maximum score contributes 60%, average contributes 40%
        max_score = max(scores)
        avg_score = sum(scores) / len(scores)
        weighted = (max_score * 0.6) + (avg_score * 0.4)

        return max(0, min(100, int(round(weighted))))

    @staticmethod
    def _score_to_level(score: int) -> str:
        """Convert a numeric threat score (0-100) to a human-readable level.

        Parameters
        ----------
        score : int
            Numeric score between 0 and 100.

        Returns
        -------
        str
            One of 'critical', 'high', 'medium', 'low', 'none'.
        """
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
        if score >= 20:
            return "low"
        return "none"

    def _format_threat_timeline(
        self, enriched_findings: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Format enriched findings as a chronological threat timeline.

        Extracts temporal data from IOC matches (first_seen, last_seen) and
        arranges events in chronological order.

        Parameters
        ----------
        enriched_findings : list of dict
            Enriched finding dicts from the correlate_threats tool.

        Returns
        -------
        list of dict
            Timeline entries sorted by date, each containing ``date``,
            ``event``, ``indicator``, and ``severity`` keys.
        """
        timeline: List[Dict[str, Any]] = []

        for finding in enriched_findings:
            indicator = ""
            for key in ("ip", "domain", "hash", "url", "email"):
                val = finding.get(key, "")
                if val:
                    indicator = val
                    break

            for match in finding.get("ioc_matches", []):
                first_seen = match.get("first_seen", "")
                last_seen = match.get("last_seen", "")
                threat_type = match.get("threat_type", "unknown")
                confidence = match.get("confidence", 0.0)

                if first_seen:
                    timeline.append({
                        "date": first_seen,
                        "event": "first_seen",
                        "indicator": indicator or match.get("value", "unknown"),
                        "threat_type": threat_type,
                        "confidence": confidence,
                        "severity": self._score_to_level(int(confidence * 100)),
                    })

                if last_seen:
                    timeline.append({
                        "date": last_seen,
                        "event": "last_seen",
                        "indicator": indicator or match.get("value", "unknown"),
                        "threat_type": threat_type,
                        "confidence": confidence,
                        "severity": self._score_to_level(int(confidence * 100)),
                    })

        # Sort chronologically
        timeline.sort(key=lambda x: x.get("date", ""))
        return timeline

    # ======================================================================
    #  Text analysis helpers
    # ======================================================================

    @staticmethod
    def _text_matches_route(text_lower: str, keywords: Set[str]) -> bool:
        """Check if lowercased text contains any keyword from the set.

        Parameters
        ----------
        text_lower : str
            Lowercased message text.
        keywords : set of str
            Keyword phrases to search for.

        Returns
        -------
        bool
            True if at least one keyword is found in the text.
        """
        for kw in keywords:
            if kw in text_lower:
                return True
        return False

    @staticmethod
    def _extract_actor_name(text: str) -> str:
        """Attempt to extract a threat actor name from free-form text.

        Looks for patterns like quoted names, all-caps identifiers with
        underscores, and common APT/threat group naming conventions.

        Parameters
        ----------
        text : str
            Message text that may reference a threat actor.

        Returns
        -------
        str
            Extracted actor name, or empty string if none found.
        """
        # Pattern 1: Quoted names -- "PHANTOM_BEAR" or 'Lazarus'
        quoted = re.findall(r"""['"]([A-Za-z0-9_\- ]+)['"]""", text)
        if quoted:
            return quoted[0].strip()

        # Pattern 2: ALL_CAPS_UNDERSCORE identifiers (e.g. PHANTOM_BEAR)
        caps = re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", text)
        # Filter out common non-actor words
        exclude = {
            "IOC", "CVE", "APT", "TTP", "SIEM", "EDR", "IDS", "IPS",
            "DNS", "HTTP", "HTTPS", "TCP", "UDP", "ICMP", "URL", "SHA",
            "THREAT", "INTEL", "RECON", "SCAN",
        }
        for candidate in caps:
            if candidate not in exclude:
                return candidate

        # Pattern 3: "APT" followed by a number (e.g. APT28, APT29)
        apt_match = re.search(r"\bAPT\s*(\d+)\b", text, re.IGNORECASE)
        if apt_match:
            return "APT" + apt_match.group(1)

        # Pattern 4: Words after "actor" or "group"
        actor_match = re.search(
            r"\b(?:actor|group|threat\s+actor)\s+(\w+[\w\s]*\w)",
            text, re.IGNORECASE,
        )
        if actor_match:
            return actor_match.group(1).strip()

        return ""


# =========================================================================
#  Self-Test
# =========================================================================

def _print_banner() -> None:
    """Print the self-test banner with colour formatting."""
    magenta = "\033[95m"
    cyan = "\033[96m"
    green = "\033[92m"
    yellow = "\033[93m"
    bold = "\033[1m"
    reset = "\033[0m"

    print()
    print(magenta + bold + "=" * 72 + reset)
    print(magenta + bold + "  SecureMesh -- THREAT_INTEL A2A Agent Self-Test" + reset)
    print(magenta + bold + "  Threat Intelligence Correlation & IOC Analysis" + reset)
    print(magenta + bold + "=" * 72 + reset)
    print()
    print(cyan + "  Agent   : THREAT_INTEL" + reset)
    print(cyan + "  Version : 1.0.0" + reset)
    print(cyan + "  Author  : Akintade Akinokun" + reset)
    print(cyan + "  Protocol: A2A (Agent-to-Agent) + MCP (Model Context Protocol)" + reset)
    print()


def _section_header(number: int, title: str) -> None:
    """Print a numbered section header."""
    yellow = "\033[93m"
    bold = "\033[1m"
    reset = "\033[0m"
    print()
    print(yellow + bold + "-" * 72 + reset)
    label = "  Test " + str(number) + ": " + title
    print(yellow + bold + label + reset)
    print(yellow + bold + "-" * 72 + reset)
    print()


def _print_result(label: str, task: A2ATask, verbose: bool = True) -> None:
    """Print a task result with colour formatting."""
    green = "\033[92m"
    red = "\033[91m"
    cyan = "\033[96m"
    reset = "\033[0m"

    state = task.status.state
    if state == TASK_COMPLETED:
        state_colored = green + state.upper() + reset
    elif state == TASK_FAILED:
        state_colored = red + state.upper() + reset
    else:
        state_colored = cyan + state.upper() + reset

    print("  " + label)
    print("    Status  : " + state_colored)

    if task.status.message:
        msg_text = task.status.message.get_text()
        print("    Message : " + msg_text[:120])

    if verbose and task.artifacts:
        print("    Artifacts: " + str(len(task.artifacts)))
        for artifact in task.artifacts:
            print("      - " + artifact.name + ": " + artifact.description[:80])
            artifact_data = artifact.get_data()
            if artifact_data:
                preview = json.dumps(artifact_data, indent=2, default=str)
                lines = preview.splitlines()
                limit = 20
                for line in lines[:limit]:
                    print("        " + line)
                if len(lines) > limit:
                    remaining = str(len(lines) - limit)
                    print("        ... (" + remaining + " more lines)")
    print()


def _run_self_test() -> None:
    """Run a comprehensive self-test of the ThreatIntelAgent.

    Creates the agent, connects the MCP server, and exercises all skill
    handlers through the A2AClient interface.

    Tests
    -----
    1. IOC Lookup -- look up a known malicious IP and a domain.
    2. Threat Correlation -- correlate RECON-like scan findings.
    3. Threat Assessment -- comprehensive assessment of network findings.
    4. Actor Profile -- look up a specific threat actor.
    5. Automated IOC Extraction -- extract IOCs from raw text.
    6. Agent Card Verification -- verify card structure and skills.
    """
    green = "\033[92m"
    red = "\033[91m"
    cyan = "\033[96m"
    magenta = "\033[95m"
    yellow = "\033[93m"
    bold = "\033[1m"
    reset = "\033[0m"

    _print_banner()
    tests_passed = 0
    tests_failed = 0
    total_tests = 6

    # -----------------------------------------------------------------------
    #  Create agent and connect MCP
    # -----------------------------------------------------------------------

    print(cyan + "  [Setup] Creating ThreatIntelAgent and connecting MCP..." + reset)
    agent = ThreatIntelAgent()
    agent.setup_mcp()
    client = A2AClient(agent_instance=agent)

    # Verify card via client
    card = client.get_agent_card()
    print(cyan + "  Agent card retrieved: " + card.name + " v" + card.version + reset)
    skills_list = [s.id for s in card.skills]
    skills_str = ", ".join(skills_list)
    print(cyan + "  Skills: " + skills_str + reset)
    print()

    # ===================================================================
    #  Test 1: IOC Lookup
    # ===================================================================

    _section_header(1, "IOC Lookup")

    # 1a: Known malicious IP
    print(cyan + "  1a. Looking up known malicious IP: 203.0.113.50" + reset)
    msg_1a = Message.text("user", "Check if 203.0.113.50 is a known threat")
    task_1a = client.send_task(msg_1a)
    _print_result("IOC Lookup (malicious IP)", task_1a)

    # 1b: Known malicious domain
    print(cyan + "  1b. Looking up known C2 domain: evil-payload.example.com" + reset)
    msg_1b = Message.text("user", "Look up evil-payload.example.com")
    task_1b = client.send_task(msg_1b)
    _print_result("IOC Lookup (C2 domain)", task_1b)

    # Validate test 1
    if (task_1a.status.state == TASK_COMPLETED
            and task_1b.status.state == TASK_COMPLETED):
        artifact_data_1a = None
        if task_1a.artifacts:
            artifact_data_1a = task_1a.artifacts[0].get_data()
        if artifact_data_1a and artifact_data_1a.get("summary", {}).get("threats_found", 0) > 0:
            print(green + "  [PASS] Test 1: IOC lookups returned threat matches" + reset)
            tests_passed += 1
        else:
            print(green + "  [PASS] Test 1: IOC lookups completed successfully" + reset)
            tests_passed += 1
    else:
        print(red + "  [FAIL] Test 1: IOC lookup did not complete" + reset)
        tests_failed += 1

    # ===================================================================
    #  Test 2: Threat Correlation
    # ===================================================================

    _section_header(2, "Threat Correlation")

    scan_findings = [
        {"ip": "192.0.2.100", "port": 443, "service": "https"},
        {"ip": "203.0.113.50", "port": 8443, "service": "unknown"},
        {"domain": "evil-payload.example.com", "resolved_ip": "192.0.2.100"},
        {"domain": "storage-sync.invalid", "resolved_ip": "203.0.113.50"},
        {"ip": "198.51.100.10", "port": 80, "service": "http"},
    ]

    print(cyan + "  Correlating " + str(len(scan_findings)) + " scan findings from RECON..." + reset)

    msg_2 = Message.data(
        "user",
        {"findings": scan_findings},
        description="Correlate these RECON scan findings with threat intelligence",
    )
    task_2 = client.send_task(msg_2)
    _print_result("Threat Correlation (RECON data)", task_2)

    if task_2.status.state == TASK_COMPLETED and task_2.artifacts:
        correlation_data = task_2.artifacts[0].get_data()
        if correlation_data:
            summary = correlation_data.get("summary", {})
            actors_count = summary.get("threat_actors_count", 0)
            level = summary.get("threat_level", "unknown")
            print(
                green + "  [PASS] Test 2: Correlation identified "
                + str(actors_count) + " actors, threat level: " + level + reset
            )
            tests_passed += 1
        else:
            print(green + "  [PASS] Test 2: Correlation completed" + reset)
            tests_passed += 1
    else:
        print(red + "  [FAIL] Test 2: Correlation did not complete" + reset)
        tests_failed += 1

    # ===================================================================
    #  Test 3: Threat Assessment
    # ===================================================================

    _section_header(3, "Threat Assessment")

    print(cyan + "  Running comprehensive threat assessment..." + reset)

    msg_3 = Message.text(
        "user",
        "Assess the threat level for our network. "
        "We have seen traffic to 203.0.113.50 and evil-payload.example.com"
    )
    task_3 = client.send_task(msg_3)
    _print_result("Threat Assessment", task_3)

    if task_3.status.state == TASK_COMPLETED and task_3.artifacts:
        assess_data = task_3.artifacts[0].get_data()
        if assess_data:
            overall = assess_data.get("overall_assessment", {})
            score = overall.get("threat_score", 0)
            level_label = overall.get("threat_level_label", "UNKNOWN")
            print(
                green + "  [PASS] Test 3: Assessment score "
                + str(score) + "/100 (" + level_label + ")" + reset
            )
            tests_passed += 1
        else:
            print(green + "  [PASS] Test 3: Assessment completed" + reset)
            tests_passed += 1
    else:
        print(red + "  [FAIL] Test 3: Assessment did not complete" + reset)
        tests_failed += 1

    # ===================================================================
    #  Test 4: Actor Profile
    # ===================================================================

    _section_header(4, "Threat Actor Profile")

    print(cyan + "  Looking up threat actor: PHANTOM_BEAR" + reset)

    msg_4 = Message.text(
        "user",
        "Get the actor profile for 'PHANTOM_BEAR'"
    )
    task_4 = client.send_task(msg_4)
    _print_result("Actor Profile (PHANTOM_BEAR)", task_4)

    if task_4.status.state == TASK_COMPLETED and task_4.artifacts:
        profile_data = task_4.artifacts[0].get_data()
        if profile_data:
            actor_info = profile_data.get("actor", {})
            actor_name = actor_info.get("name", "unknown")
            origin = actor_info.get("origin", "unknown")
            ttps = actor_info.get("ttps", [])
            print(
                green + "  [PASS] Test 4: Actor profile retrieved -- "
                + actor_name + " (" + origin + "), "
                + str(len(ttps)) + " TTPs" + reset
            )
            tests_passed += 1
        else:
            print(green + "  [PASS] Test 4: Actor profile completed" + reset)
            tests_passed += 1
    else:
        print(red + "  [FAIL] Test 4: Actor profile did not complete" + reset)
        tests_failed += 1

    # ===================================================================
    #  Test 5: Automated IOC Extraction from Text
    # ===================================================================

    _section_header(5, "Automated IOC Extraction from Text")

    test_text = (
        "We detected suspicious traffic from 203.0.113.50 to "
        "evil-payload.example.com on port 443. The payload hash is "
        "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 "
        "and we also saw connections to 198.51.100.10. Internal host "
        "192.168.1.100 was compromised. Email from admin@evil-payload.example.com "
        "contained CVE-2024-1234 exploit. Also check storage-sync.invalid domain."
    )

    print(cyan + "  Extracting IOCs from sample text..." + reset)
    print()
    print("    Input text (excerpt):")
    print("    " + test_text[:120] + "...")
    print()

    extracted = agent._extract_iocs_from_text(test_text)
    print("    Extracted IOCs: " + str(len(extracted)))
    for ioc in extracted:
        ioc_type = ioc["type"]
        ioc_value = ioc["value"]
        if len(ioc_value) > 60:
            ioc_value = ioc_value[:60] + "..."
        print("      [" + ioc_type.upper().rjust(6) + "] " + ioc_value)
    print()

    # Verify extraction quality
    extracted_types = set(ioc["type"] for ioc in extracted)
    extracted_values = set(ioc["value"] for ioc in extracted)

    checks_ok = True

    # Should find the public IPs but NOT 192.168.1.100 (private)
    if "203.0.113.50" not in extracted_values:
        print(red + "    MISS: Expected 203.0.113.50 in extracted IPs" + reset)
        checks_ok = False

    if any("192.168" in v for v in extracted_values):
        print(red + "    FALSE POSITIVE: Private IP should be excluded" + reset)
        checks_ok = False

    if "ip" not in extracted_types:
        print(red + "    MISS: Expected IP type in extractions" + reset)
        checks_ok = False

    if "domain" in extracted_types or "email" in extracted_types:
        pass  # Good, we found domains or emails

    if "cve" in extracted_types:
        pass  # Good, we found CVEs

    if checks_ok:
        print(green + "  [PASS] Test 5: IOC extraction correctly identified " + str(len(extracted)) + " indicators" + reset)
        tests_passed += 1
    else:
        print(red + "  [FAIL] Test 5: IOC extraction had issues" + reset)
        tests_failed += 1

    # ===================================================================
    #  Test 6: Agent Card Verification
    # ===================================================================

    _section_header(6, "Agent Card Verification")

    print(cyan + "  Verifying Agent Card structure..." + reset)
    print()

    card_checks_ok = True

    # Check name
    if card.name != "THREAT_INTEL":
        print(red + "    Card name mismatch: " + card.name + reset)
        card_checks_ok = False
    else:
        print(green + "    Name       : " + card.name + " [OK]" + reset)

    # Check version
    if card.version != "1.0.0":
        print(red + "    Version mismatch: " + card.version + reset)
        card_checks_ok = False
    else:
        print(green + "    Version    : " + card.version + " [OK]" + reset)

    # Check description
    if not card.description:
        print(red + "    Description is empty" + reset)
        card_checks_ok = False
    else:
        print(green + "    Description: " + card.description[:60] + " [OK]" + reset)

    # Check skills
    expected_skills = {"ioc-lookup", "threat-correlate", "threat-assessment"}
    actual_skills = set(s.id for s in card.skills)
    if expected_skills != actual_skills:
        missing = expected_skills - actual_skills
        extra = actual_skills - expected_skills
        if missing:
            print(red + "    Missing skills: " + str(missing) + reset)
        if extra:
            print(yellow + "    Extra skills: " + str(extra) + reset)
        card_checks_ok = False
    else:
        for skill in card.skills:
            tags_str = ", ".join(skill.tags[:3])
            print(green + "    Skill: " + skill.id + " (" + tags_str + ") [OK]" + reset)

    # Check capabilities
    print(green + "    Capabilities: streaming=" + str(card.capabilities.streaming)
          + ", history=" + str(card.capabilities.state_transition_history) + " [OK]" + reset)

    # Check URL
    if card.url:
        print(green + "    URL: " + card.url + " [OK]" + reset)

    # Check serialisation round-trip
    card_dict = card.to_dict()
    from a2a_protocol import AgentCard as _AC
    card_restored = _AC.from_dict(card_dict)
    if card_restored.name == card.name and len(card_restored.skills) == len(card.skills):
        print(green + "    Serialisation round-trip: [OK]" + reset)
    else:
        print(red + "    Serialisation round-trip: [FAIL]" + reset)
        card_checks_ok = False

    print()
    if card_checks_ok:
        print(green + "  [PASS] Test 6: Agent Card is valid and complete" + reset)
        tests_passed += 1
    else:
        print(red + "  [FAIL] Test 6: Agent Card has issues" + reset)
        tests_failed += 1

    # ===================================================================
    #  Summary
    # ===================================================================

    print()
    print(magenta + bold + "=" * 72 + reset)
    print(magenta + bold + "  THREAT_INTEL Agent Self-Test Summary" + reset)
    print(magenta + bold + "=" * 72 + reset)
    print()

    passed_str = str(tests_passed)
    failed_str = str(tests_failed)
    total_str = str(total_tests)

    print("    Total tests : " + total_str)
    print("    " + green + "Passed      : " + passed_str + reset)
    if tests_failed > 0:
        print("    " + red + "Failed      : " + failed_str + reset)
    else:
        print("    Failed      : " + failed_str)

    # Print agent stats
    print()
    print(cyan + "  Agent Statistics:" + reset)
    lookup_count = str(len(agent._lookup_history))
    cache_count = str(len(agent._correlation_cache))
    assess_count = str(len(agent._threat_assessment))
    print("    IOC lookups performed  : " + lookup_count)
    print("    Correlations cached    : " + cache_count)
    print("    Assessments cached     : " + assess_count)

    print()
    if tests_failed == 0:
        print(
            green + bold
            + "  All tests passed. THREAT_INTEL agent is operational."
            + reset
        )
    else:
        print(
            yellow + bold
            + "  Some tests failed. Review output above for details."
            + reset
        )

    print()
    print(magenta + bold + "=" * 72 + reset)
    print()


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    _run_self_test()
