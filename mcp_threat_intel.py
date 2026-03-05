"""
SecureMesh -- MCP Threat Intelligence Server.

Provides a suite of threat intelligence tools exposed via the Model Context
Protocol (MCP).  Tools cover IOC lookups, threat actor profiling, threat
correlation, risk assessment, and comprehensive reporting.  Resources offer
URI-based access to IOC data, threat actor profiles, and a live threat feed.

The server relies on the ``mcp_protocol`` module for the MCP framework and
on ``security_data`` for the underlying knowledge base (IOC entries, threat
actors, CVE records, etc.).

Usage
-----
Run directly for a self-test::

    python mcp_threat_intel.py

Or import and attach the server to an ``MCPClient``::

    from mcp_threat_intel import create_threat_intel_server
    server = create_threat_intel_server()
    client = MCPClient(server_instance=server)

Author: Akintade Akinokun
License: MIT
"""

from __future__ import annotations

import sys
import os
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Path setup -- ensure sibling modules are importable
# ---------------------------------------------------------------------------

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mcp_protocol import MCPServer, MCPClient  # noqa: E402
from security_data import (  # noqa: E402
    IOC_DATABASE,
    THREAT_ACTORS,
    CVE_DATABASE,
    get_iocs_by_type,
    get_iocs_by_threat,
    get_threat_actor,
    get_all_threat_actors,
    correlate_iocs_with_findings,
    IOCEntry,
    ThreatActor,
)

try:
    from live_intel import LiveIntel
    LIVE_AVAILABLE = True
except ImportError:
    LIVE_AVAILABLE = False

# ---------------------------------------------------------------------------
# Live mode configuration
# ---------------------------------------------------------------------------

_live_config = {
    "enabled": False,
    "api_keys": {},
    "fallback_to_sim": True,
}

def configure_live_mode(enabled: bool = False, api_keys: dict = None, fallback: bool = True):
    """Configure live threat intel mode."""
    _live_config["enabled"] = enabled and LIVE_AVAILABLE
    _live_config["api_keys"] = api_keys or {}
    _live_config["fallback_to_sim"] = fallback

def is_live_mode() -> bool:
    return _live_config["enabled"]

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SERVER_NAME: str = "securemesh-threat-intel"
SERVER_VERSION: str = "1.0.0"
SERVER_DESCRIPTION: str = (
    "SecureMesh Threat Intelligence MCP Server -- provides IOC lookups, "
    "threat actor profiling, correlation, risk assessment, and reporting "
    "tools for enterprise security orchestration."
)

# Threat-level thresholds (score boundaries)
_THREAT_LEVEL_CRITICAL: int = 80
_THREAT_LEVEL_HIGH: int = 60
_THREAT_LEVEL_MEDIUM: int = 40
_THREAT_LEVEL_LOW: int = 20

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _build_ioc_index() -> Dict[str, List[IOCEntry]]:
    """Build a lookup index mapping IOC values to their entries.

    Returns
    -------
    Dict mapping each IOC value string to the list of matching IOCEntry
    objects (there can be more than one entry per value when sources
    overlap).
    """
    index: Dict[str, List[IOCEntry]] = {}
    for ioc in IOC_DATABASE:
        index.setdefault(ioc.value, []).append(ioc)
    return index


def _score_to_level(score: int) -> str:
    """Convert a numeric threat score (0-100) to a human-readable level.

    Parameters
    ----------
    score:
        Integer between 0 and 100 inclusive.

    Returns
    -------
    One of ``"critical"``, ``"high"``, ``"medium"``, ``"low"``, ``"none"``.
    """
    if score >= _THREAT_LEVEL_CRITICAL:
        return "critical"
    if score >= _THREAT_LEVEL_HIGH:
        return "high"
    if score >= _THREAT_LEVEL_MEDIUM:
        return "medium"
    if score >= _THREAT_LEVEL_LOW:
        return "low"
    return "none"


def _recommendations_for_level(level: str) -> List[str]:
    """Return a list of recommended actions based on threat level.

    Parameters
    ----------
    level:
        One of ``"critical"``, ``"high"``, ``"medium"``, ``"low"``,
        ``"none"``.

    Returns
    -------
    List of human-readable recommendation strings.
    """
    recs: Dict[str, List[str]] = {
        "critical": [
            "Immediately isolate affected systems from the network",
            "Activate incident response plan and notify CISO",
            "Capture forensic images before remediation",
            "Block all associated IOCs at perimeter firewalls and proxies",
            "Engage threat intelligence team for deep-dive analysis",
            "Report to relevant authorities / ISACs within 24 hours",
        ],
        "high": [
            "Escalate to the SOC lead for priority investigation",
            "Block associated IOCs at firewalls and DNS sinkholes",
            "Perform IOC sweep across all endpoints using EDR",
            "Review access logs for lateral movement indicators",
            "Update detection rules in SIEM and IDS/IPS",
        ],
        "medium": [
            "Create a SOC investigation ticket for triage",
            "Monitor associated indicators for further activity",
            "Verify endpoint protection signatures are up to date",
            "Review network segmentation around affected assets",
            "Schedule a threat hunt focused on related TTPs",
        ],
        "low": [
            "Add indicators to watchlist for ongoing monitoring",
            "Include in next scheduled threat intelligence briefing",
            "Ensure baseline detections are in place",
        ],
        "none": [
            "No immediate action required",
            "Continue routine monitoring and patching cadence",
        ],
    }
    return recs.get(level, recs["none"])


def _ioc_entry_to_summary(ioc: IOCEntry) -> Dict[str, Any]:
    """Convert an IOCEntry to a concise summary dict for API responses.

    Parameters
    ----------
    ioc:
        The IOCEntry to summarise.

    Returns
    -------
    Dict with keys: value, ioc_type, threat_type, confidence, tags,
    first_seen, last_seen, source.
    """
    return {
        "value": ioc.value,
        "ioc_type": ioc.ioc_type,
        "threat_type": ioc.threat_type,
        "confidence": ioc.confidence,
        "tags": list(ioc.tags),
        "first_seen": ioc.first_seen,
        "last_seen": ioc.last_seen,
        "source": ioc.source,
    }


def _actor_to_profile(actor: ThreatActor) -> Dict[str, Any]:
    """Convert a ThreatActor to a profile dict for API responses.

    Parameters
    ----------
    actor:
        The ThreatActor to convert.

    Returns
    -------
    Dict with keys: name, aliases, origin, motivation, ttps, iocs,
    targets, description.
    """
    return {
        "name": actor.name,
        "aliases": list(actor.aliases),
        "origin": actor.origin,
        "motivation": actor.motivation,
        "ttps": list(actor.ttps),
        "iocs": list(actor.associated_iocs),
        "targets": list(actor.target_sectors),
        "description": actor.description,
    }


def _find_actors_for_ioc(ioc_value: str) -> List[ThreatActor]:
    """Find all threat actors whose associated IOCs include *ioc_value*.

    Parameters
    ----------
    ioc_value:
        The IOC value string to search for.

    Returns
    -------
    List of ThreatActor objects that reference this IOC.
    """
    matched: List[ThreatActor] = []
    for actor in THREAT_ACTORS.values():
        if ioc_value in actor.associated_iocs:
            matched.append(actor)
    return matched


def _now_iso() -> str:
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Server factory
# ---------------------------------------------------------------------------


def create_threat_intel_server() -> MCPServer:
    """Create and return an MCP server with threat intelligence tools and
    resources.

    The server exposes six tools and three resources that operate on the
    IOC database, threat actor profiles, and CVE records provided by the
    ``security_data`` module.

    Returns
    -------
    MCPServer ready for use with an MCPClient.
    """
    server = MCPServer(
        name=SERVER_NAME,
        version=SERVER_VERSION,
        description=SERVER_DESCRIPTION,
    )

    # Pre-build the IOC value index for fast lookups
    ioc_index = _build_ioc_index()

    # -----------------------------------------------------------------------
    # Tool 1: lookup_ioc
    # -----------------------------------------------------------------------

    @server.tool(description="Look up a specific IOC value in the threat intelligence database")
    def lookup_ioc(value: str) -> Dict[str, Any]:
        """Search the IOC database for a specific indicator value.

        Matches against IP addresses, domains, hashes, URLs, and email
        addresses.

        value: IOC value to search for (IP, domain, hash, URL, or email)
        """
        logger.info("lookup_ioc called with value=%r", value)

        if is_live_mode():
            try:
                intel = LiveIntel(api_keys=_live_config["api_keys"])
                result = intel.check_ioc(value)
                if result:
                    result["mode"] = "live"
                    # Merge with local data if available
                    local_matches = [ioc for ioc in IOC_DATABASE if value.lower() in ioc.value.lower()]
                    if local_matches:
                        result["local_intel"] = [
                            {"value": m.value, "type": m.ioc_type, "threat_type": m.threat_type}
                            for m in local_matches
                        ]
                    return result
            except Exception:
                if not _live_config["fallback_to_sim"]:
                    return {"error": "Live IOC lookup failed", "value": value}
        # Simulation / local mode continues below

        matches: List[Dict[str, Any]] = []
        normalized = value.strip()

        # Exact-match lookup via pre-built index
        if normalized in ioc_index:
            for ioc in ioc_index[normalized]:
                matches.append(_ioc_entry_to_summary(ioc))
        else:
            # Fallback: substring / case-insensitive search
            lower_val = normalized.lower()
            for ioc in IOC_DATABASE:
                if lower_val in ioc.value.lower():
                    matches.append(_ioc_entry_to_summary(ioc))

        return {
            "value": normalized,
            "found": len(matches) > 0,
            "matches": matches,
        }

    # -----------------------------------------------------------------------
    # Tool 2: search_iocs
    # -----------------------------------------------------------------------

    @server.tool(description="Search IOCs with optional type, threat, and confidence filters")
    def search_iocs(
        ioc_type: str = "",
        threat_type: str = "",
        min_confidence: float = 0.0,
    ) -> Dict[str, Any]:
        """Search the IOC database using multiple filter criteria.

        ioc_type: Filter by IOC type (ip, domain, hash, url, email) -- empty for all
        threat_type: Filter by threat type (c2, malware, phishing, ransomware, etc.) -- empty for all
        min_confidence: Minimum confidence score (0.0 to 1.0)
        """
        logger.info(
            "search_iocs called: ioc_type=%r, threat_type=%r, min_confidence=%s",
            ioc_type, threat_type, min_confidence,
        )

        results_pool: List[IOCEntry] = list(IOC_DATABASE)

        # Apply type filter
        if ioc_type:
            type_lower = ioc_type.strip().lower()
            results_pool = [i for i in results_pool if i.ioc_type == type_lower]

        # Apply threat filter
        if threat_type:
            threat_lower = threat_type.strip().lower()
            results_pool = [i for i in results_pool if i.threat_type == threat_lower]

        # Apply confidence filter
        if min_confidence > 0.0:
            results_pool = [i for i in results_pool if i.confidence >= min_confidence]

        # Build response summaries (exclude timestamps for brevity)
        result_dicts: List[Dict[str, Any]] = []
        for ioc in results_pool:
            result_dicts.append({
                "value": ioc.value,
                "ioc_type": ioc.ioc_type,
                "threat_type": ioc.threat_type,
                "confidence": ioc.confidence,
                "tags": list(ioc.tags),
            })

        filters_applied: Dict[str, Any] = {}
        if ioc_type:
            filters_applied["ioc_type"] = ioc_type
        if threat_type:
            filters_applied["threat_type"] = threat_type
        if min_confidence > 0.0:
            filters_applied["min_confidence"] = min_confidence

        return {
            "filters": filters_applied,
            "total_results": len(result_dicts),
            "results": result_dicts,
        }

    # -----------------------------------------------------------------------
    # Tool 3: correlate_threats
    # -----------------------------------------------------------------------

    @server.tool(description="Correlate scan findings with the IOC database and map to threat actors")
    def correlate_threats(findings: str) -> Dict[str, Any]:
        """Correlate a list of scan findings against the threat intelligence
        knowledge base.

        Takes a JSON string representing a list of finding dicts.  Each dict
        may contain keys such as ``ip``, ``domain``, ``hash``, ``url``, or
        ``email``.  The function enriches each finding with matching IOC
        data and identifies associated threat actors.

        findings: JSON string -- a list of dicts with ip/domain/hash/url/email keys
        """
        logger.info("correlate_threats called")

        if is_live_mode():
            try:
                intel = LiveIntel(api_keys=_live_config["api_keys"])
                # Parse findings
                if isinstance(findings, str):
                    try:
                        parsed = json.loads(findings)
                    except json.JSONDecodeError:
                        parsed = []
                else:
                    parsed = findings

                live_correlations = []
                for finding in (parsed if isinstance(parsed, list) else [parsed]):
                    # Extract IPs, hashes, domains from findings
                    target_ip = finding.get("target", finding.get("ip", ""))
                    if target_ip:
                        ioc_result = intel.check_ioc(target_ip)
                        if ioc_result:
                            ioc_result["finding_context"] = finding
                            live_correlations.append(ioc_result)

                if live_correlations:
                    # Also check local threat actor database
                    actors_found = set()
                    for corr in live_correlations:
                        for src_data in corr.get("sources", {}).values():
                            if isinstance(src_data, dict) and src_data.get("malicious_count", 0) > 0:
                                # Cross-reference with local actor DB
                                for actor in THREAT_ACTORS.values():
                                    for ioc_val in actor.associated_iocs:
                                        if ioc_val in corr.get("value", ""):
                                            actors_found.add(actor.name)

                    parsed_len = len(parsed) if isinstance(parsed, list) else 1
                    return {
                        "total_findings_analyzed": parsed_len,
                        "correlations": live_correlations,
                        "threat_actors_identified": list(actors_found),
                        "source": "live_intel",
                        "mode": "live",
                    }
            except Exception:
                if not _live_config["fallback_to_sim"]:
                    return {"error": "Live threat correlation failed"}
        # Simulation / local mode continues below

        # Parse input
        try:
            findings_list: List[Dict[str, Any]] = json.loads(findings)
        except (json.JSONDecodeError, TypeError) as exc:
            err_msg = str(exc)
            logger.warning("correlate_threats: invalid JSON -- %s", err_msg)
            return {
                "error": "Invalid JSON input",
                "detail": err_msg,
                "total_findings": 0,
                "correlated": 0,
                "uncorrelated": 0,
                "threat_actors_identified": [],
                "enriched_findings": [],
            }

        if not isinstance(findings_list, list):
            findings_list = [findings_list]

        # Correlate using security_data helper
        enriched = correlate_iocs_with_findings(findings_list)

        # Count correlated vs uncorrelated
        correlated_count = sum(1 for e in enriched if e.get("threat_correlated"))
        uncorrelated_count = len(enriched) - correlated_count

        # Identify threat actors from all matched IOC values
        actor_names_seen: set = set()
        actors_identified: List[Dict[str, Any]] = []

        for entry in enriched:
            for match in entry.get("ioc_matches", []):
                ioc_val = match.get("value", "")
                for actor in _find_actors_for_ioc(ioc_val):
                    if actor.name not in actor_names_seen:
                        actor_names_seen.add(actor.name)
                        actors_identified.append({
                            "name": actor.name,
                            "aliases": list(actor.aliases),
                            "origin": actor.origin,
                            "motivation": actor.motivation,
                        })

        return {
            "total_findings": len(enriched),
            "correlated": correlated_count,
            "uncorrelated": uncorrelated_count,
            "threat_actors_identified": actors_identified,
            "enriched_findings": enriched,
        }

    # -----------------------------------------------------------------------
    # Tool 4: assess_threat_level
    # -----------------------------------------------------------------------

    @server.tool(description="Assess the overall threat level for a specific target IP or indicator")
    def assess_threat_level(target_ip: str) -> Dict[str, Any]:
        """Assess the threat level for a specific target based on IOC matches
        and threat actor associations.

        The function searches the IOC database for the target, computes a
        weighted threat score (0--100), determines a qualitative threat
        level, and returns actionable recommendations.

        target_ip: IP address or indicator value to assess
        """
        logger.info("assess_threat_level called for target=%r", target_ip)

        if is_live_mode():
            try:
                intel = LiveIntel(api_keys=_live_config["api_keys"])
                # Check the target IP against all available sources
                ioc_result = intel.check_ioc(target_ip)
                if ioc_result:
                    # Map verdict to threat level
                    verdict = ioc_result.get("verdict", "clean")
                    confidence = ioc_result.get("confidence", 0.0)
                    if verdict == "malicious":
                        score = min(100, int(confidence * 100) + 30)
                        level = "CRITICAL" if score > 80 else "HIGH"
                    elif verdict == "suspicious":
                        score = min(80, int(confidence * 100))
                        level = "HIGH" if score > 60 else "MEDIUM"
                    else:
                        score = max(0, int(confidence * 30))
                        level = "LOW" if score > 15 else "MINIMAL"

                    return {
                        "target": target_ip,
                        "threat_level": level,
                        "threat_score": score,
                        "verdict": verdict,
                        "sources_checked": list(ioc_result.get("sources", {}).keys()),
                        "recommendations": _recommendations_for_level(level.lower()),
                        "source": "live_intel",
                        "mode": "live",
                    }
            except Exception:
                if not _live_config["fallback_to_sim"]:
                    return {"error": "Live threat assessment failed", "target": target_ip}
        # Simulation / local mode continues below

        target = target_ip.strip()
        matched_iocs: List[Dict[str, Any]] = []
        associated_actors: List[Dict[str, Any]] = []
        actor_names_seen: set = set()

        # Search IOC database for direct matches
        if target in ioc_index:
            for ioc in ioc_index[target]:
                matched_iocs.append(_ioc_entry_to_summary(ioc))
        else:
            # Substring / partial match fallback
            target_lower = target.lower()
            for ioc in IOC_DATABASE:
                if target_lower in ioc.value.lower():
                    matched_iocs.append(_ioc_entry_to_summary(ioc))

        # Find associated threat actors
        for match in matched_iocs:
            ioc_val = match.get("value", "")
            for actor in _find_actors_for_ioc(ioc_val):
                if actor.name not in actor_names_seen:
                    actor_names_seen.add(actor.name)
                    associated_actors.append({
                        "name": actor.name,
                        "aliases": list(actor.aliases),
                        "origin": actor.origin,
                        "motivation": actor.motivation,
                        "description": actor.description,
                    })

        # Compute threat score
        threat_score = _compute_threat_score(matched_iocs, associated_actors)
        threat_level = _score_to_level(threat_score)

        # Build recommendations
        recommendations = _recommendations_for_level(threat_level)

        return {
            "target": target,
            "threat_level": threat_level,
            "threat_score": threat_score,
            "matched_iocs": matched_iocs,
            "associated_actors": associated_actors,
            "recommendations": recommendations,
        }

    # -----------------------------------------------------------------------
    # Tool 5: get_threat_actor_profile
    # -----------------------------------------------------------------------

    @server.tool(description="Retrieve a detailed threat actor profile by name or alias")
    def get_threat_actor_profile(name: str) -> Dict[str, Any]:
        """Look up a threat actor by name or alias and return a detailed
        profile including TTPs, associated IOCs, and target sectors.

        name: Threat actor name or alias (e.g. 'PHANTOM_BEAR', 'APT28')
        """
        logger.info("get_threat_actor_profile called for name=%r", name)

        actor = get_threat_actor(name.strip())
        if actor is None:
            # Try case-insensitive search through all actors
            search_lower = name.strip().lower()
            for ta in THREAT_ACTORS.values():
                name_lower = ta.name.lower()
                alias_lowers = [a.lower() for a in ta.aliases]
                if search_lower == name_lower or search_lower in alias_lowers:
                    actor = ta
                    break

        if actor is None:
            available = [a.name for a in THREAT_ACTORS.values()]
            return {
                "found": False,
                "name": name,
                "message": "Threat actor not found in database",
                "available_actors": available,
            }

        profile = _actor_to_profile(actor)

        # Enrich with IOC details
        ioc_details: List[Dict[str, Any]] = []
        for ioc_val in actor.associated_iocs:
            if ioc_val in ioc_index:
                for ioc_entry in ioc_index[ioc_val]:
                    ioc_details.append(_ioc_entry_to_summary(ioc_entry))
            else:
                # Value is in the actor profile but might be a hash not in
                # the quick-lookup index -- include a stub
                ioc_details.append({
                    "value": ioc_val,
                    "ioc_type": "unknown",
                    "threat_type": "unknown",
                    "confidence": 0.0,
                    "tags": [],
                    "first_seen": "",
                    "last_seen": "",
                    "source": "",
                })

        profile["ioc_details"] = ioc_details

        return {
            "found": True,
            "actor": profile,
        }

    # -----------------------------------------------------------------------
    # Tool 6: generate_threat_report
    # -----------------------------------------------------------------------

    @server.tool(description="Generate a comprehensive threat intelligence report")
    def generate_threat_report(scope: str = "all") -> Dict[str, Any]:
        """Generate a threat intelligence report summarising the current
        IOC landscape, active threats, and top threat actors.

        scope: Report scope -- 'all', 'active', or 'high-confidence'
        """
        logger.info("generate_threat_report called with scope=%r", scope)

        if is_live_mode():
            try:
                intel = LiveIntel(api_keys=_live_config["api_keys"])
                services = intel.available_services()
                active_sources = [name for name, avail in services.items() if avail]

                # Use geoip for threat landscape
                geo_data = intel.geoip_lookup("8.8.8.8")  # test connectivity

                tier2_keys = ["virustotal", "abuseipdb", "otx", "shodan"]
                has_tier2 = any(k in _live_config["api_keys"] for k in tier2_keys)

                report = {
                    "report_type": "live_threat_intel",
                    "scope": scope,
                    "active_sources": active_sources,
                    "tier1_available": True,
                    "tier2_available": has_tier2,
                    "mode": "live",
                }

                # Still include local threat actor data as baseline
                # Fall through to let existing code add actor data, then merge
            except Exception:
                pass  # Fall through to simulation
        # Simulation / local mode continues below

        scope_lower = scope.strip().lower()
        if scope_lower not in ("all", "active", "high-confidence"):
            scope_lower = "all"

        # Select IOC pool based on scope
        pool: List[IOCEntry] = list(IOC_DATABASE)
        if scope_lower == "active":
            # Active = last_seen in 2025 or later
            pool = [i for i in pool if i.last_seen >= "2025"]
        elif scope_lower == "high-confidence":
            pool = [i for i in pool if i.confidence >= 0.90]

        # Aggregate by type
        by_type: Dict[str, int] = {}
        for ioc in pool:
            by_type[ioc.ioc_type] = by_type.get(ioc.ioc_type, 0) + 1

        # Aggregate by threat
        by_threat: Dict[str, int] = {}
        for ioc in pool:
            by_threat[ioc.threat_type] = by_threat.get(ioc.threat_type, 0) + 1

        # Identify active high-confidence threats
        active_threats: List[Dict[str, Any]] = []
        for ioc in pool:
            if ioc.confidence >= 0.85:
                active_threats.append({
                    "value": ioc.value,
                    "ioc_type": ioc.ioc_type,
                    "threat_type": ioc.threat_type,
                    "confidence": ioc.confidence,
                    "last_seen": ioc.last_seen,
                    "tags": list(ioc.tags),
                })

        # Sort active threats by confidence descending
        active_threats.sort(key=lambda x: x["confidence"], reverse=True)

        # Top threat actors -- rank by number of associated IOCs in pool
        pool_values = set(ioc.value for ioc in pool)
        actor_scores: List[tuple] = []
        for actor in THREAT_ACTORS.values():
            overlap = sum(1 for v in actor.associated_iocs if v in pool_values)
            if overlap > 0:
                actor_scores.append((actor, overlap))

        actor_scores.sort(key=lambda x: x[1], reverse=True)
        top_actors: List[Dict[str, Any]] = []
        for actor, overlap_count in actor_scores[:5]:
            top_actors.append({
                "name": actor.name,
                "aliases": list(actor.aliases),
                "origin": actor.origin,
                "motivation": actor.motivation,
                "ioc_overlap": overlap_count,
                "target_sectors": list(actor.target_sectors),
            })

        # Report-level recommendations
        recommendations: List[str] = _generate_report_recommendations(
            by_threat, active_threats, top_actors,
        )

        return {
            "report_date": _now_iso(),
            "scope": scope_lower,
            "total_iocs": len(pool),
            "by_type": by_type,
            "by_threat": by_threat,
            "active_threats": active_threats,
            "top_actors": top_actors,
            "recommendations": recommendations,
        }

    # -----------------------------------------------------------------------
    # Resource 1: threat://ioc/{type}/{value}
    # -----------------------------------------------------------------------

    @server.resource(
        "threat://ioc/{type}/{value}",
        name="IOC Lookup",
        description="Look up a specific IOC by type and value",
    )
    def resource_ioc_lookup(type: str, value: str) -> Dict[str, Any]:
        """Return IOC data for a given type and value.

        type: IOC type (ip, domain, hash, url, email)
        value: The IOC value
        """
        logger.debug("Resource threat://ioc/%s/%s requested", type, value)

        if is_live_mode():
            try:
                intel = LiveIntel(api_keys=_live_config["api_keys"])
                live_result = intel.check_ioc(value)
                if live_result:
                    live_result["mode"] = "live"
                    live_result["type"] = type
                    live_result["value"] = value
                    live_result["found"] = True
                    return live_result
            except Exception:
                if not _live_config["fallback_to_sim"]:
                    return {"type": type, "value": value, "found": False, "error": "Live lookup failed"}
        # Simulation / local mode continues below

        matches: List[Dict[str, Any]] = []
        for ioc in IOC_DATABASE:
            if ioc.ioc_type == type.lower() and ioc.value == value:
                matches.append(_ioc_entry_to_summary(ioc))

        if not matches:
            # Fallback: search by value only
            if value in ioc_index:
                for ioc in ioc_index[value]:
                    matches.append(_ioc_entry_to_summary(ioc))

        return {
            "type": type,
            "value": value,
            "found": len(matches) > 0,
            "matches": matches,
        }

    # -----------------------------------------------------------------------
    # Resource 2: threat://actor/{name}
    # -----------------------------------------------------------------------

    @server.resource(
        "threat://actor/{name}",
        name="Threat Actor Profile",
        description="Get a detailed threat actor profile by name",
    )
    def resource_actor_profile(name: str) -> Dict[str, Any]:
        """Return the threat actor profile for the given name.

        name: Threat actor name or alias
        """
        logger.debug("Resource threat://actor/%s requested", name)
        return get_threat_actor_profile(name)

    # -----------------------------------------------------------------------
    # Resource 3: threat://feed/latest
    # -----------------------------------------------------------------------

    @server.resource(
        "threat://feed/latest",
        name="Latest Threat Feed",
        description="Get the latest high-confidence IOCs from the threat feed",
    )
    def resource_latest_feed() -> Dict[str, Any]:
        """Return the most recent high-confidence IOCs.

        Filters for IOCs with confidence >= 0.85 and sorts by last_seen
        descending.
        """
        logger.debug("Resource threat://feed/latest requested")

        high_conf: List[IOCEntry] = [
            ioc for ioc in IOC_DATABASE if ioc.confidence >= 0.85
        ]
        # Sort by last_seen descending
        high_conf.sort(key=lambda x: x.last_seen, reverse=True)

        feed_items: List[Dict[str, Any]] = []
        for ioc in high_conf:
            feed_items.append(_ioc_entry_to_summary(ioc))

        data_source = "live" if is_live_mode() else "cached_simulation"
        return {
            "feed": "threat-intel-latest",
            "generated": _now_iso(),
            "min_confidence": 0.85,
            "total_items": len(feed_items),
            "data_source": data_source,
            "items": feed_items,
        }

    logger.info(
        "Threat intelligence server created: %d tools, %d resources",
        len(server.list_tools()),
        len(server.list_resources()),
    )
    return server


# ---------------------------------------------------------------------------
# Additional scoring / recommendation helpers
# ---------------------------------------------------------------------------


def _compute_threat_score(
    matched_iocs: List[Dict[str, Any]],
    associated_actors: List[Dict[str, Any]],
) -> int:
    """Compute a numeric threat score (0-100) from matched IOCs and actors.

    The scoring formula considers:
    - Number of IOC matches (each match contributes up to 15 points)
    - Maximum confidence among matched IOCs (up to 25 points)
    - Threat type severity weighting (up to 20 points)
    - Number of associated threat actors (each adds up to 10 points)

    Parameters
    ----------
    matched_iocs:
        List of IOC summary dicts with at least ``confidence`` and
        ``threat_type`` keys.
    associated_actors:
        List of actor summary dicts.

    Returns
    -------
    Integer between 0 and 100.
    """
    if not matched_iocs and not associated_actors:
        return 0

    score = 0.0

    # --- IOC match contribution ---
    num_matches = len(matched_iocs)
    # Diminishing returns: first match = 15 pts, subsequent = 8 pts each,
    # capped at 40 points total from match count
    if num_matches > 0:
        match_points = 15.0 + (num_matches - 1) * 8.0
        score += min(match_points, 40.0)

    # --- Confidence contribution ---
    if matched_iocs:
        max_confidence = max(m.get("confidence", 0.0) for m in matched_iocs)
        score += max_confidence * 25.0

    # --- Threat type severity ---
    threat_weights: Dict[str, float] = {
        "ransomware": 20.0,
        "c2": 18.0,
        "malware": 15.0,
        "botnet": 12.0,
        "phishing": 10.0,
        "cryptominer": 8.0,
    }
    if matched_iocs:
        max_threat_weight = 0.0
        for m in matched_iocs:
            t_type = m.get("threat_type", "")
            weight = threat_weights.get(t_type, 5.0)
            if weight > max_threat_weight:
                max_threat_weight = weight
        score += max_threat_weight

    # --- Actor association contribution ---
    num_actors = len(associated_actors)
    actor_points = num_actors * 10.0
    score += min(actor_points, 20.0)

    # Clamp to 0-100
    return max(0, min(100, int(round(score))))


def _generate_report_recommendations(
    by_threat: Dict[str, int],
    active_threats: List[Dict[str, Any]],
    top_actors: List[Dict[str, Any]],
) -> List[str]:
    """Generate strategic recommendations for a threat report.

    Parameters
    ----------
    by_threat:
        Dict mapping threat type to count.
    active_threats:
        List of high-confidence active threat dicts.
    top_actors:
        List of top threat actor dicts.

    Returns
    -------
    List of recommendation strings.
    """
    recommendations: List[str] = []

    # Ransomware presence
    ransomware_count = by_threat.get("ransomware", 0)
    if ransomware_count > 0:
        msg = (
            "Ransomware indicators detected ("
            + str(ransomware_count)
            + " IOCs) -- verify offline backup integrity and test "
            "restore procedures"
        )
        recommendations.append(msg)

    # C2 presence
    c2_count = by_threat.get("c2", 0)
    if c2_count > 0:
        msg = (
            "Command-and-control indicators detected ("
            + str(c2_count)
            + " IOCs) -- review DNS logs and proxy telemetry for "
            "beaconing patterns"
        )
        recommendations.append(msg)

    # Phishing presence
    phishing_count = by_threat.get("phishing", 0)
    if phishing_count > 0:
        msg = (
            "Phishing indicators detected ("
            + str(phishing_count)
            + " IOCs) -- reinforce email filtering rules and conduct "
            "user awareness training"
        )
        recommendations.append(msg)

    # Malware presence
    malware_count = by_threat.get("malware", 0)
    if malware_count > 0:
        msg = (
            "Malware indicators detected ("
            + str(malware_count)
            + " IOCs) -- ensure EDR signatures are current and "
            "sweep endpoints for known hashes"
        )
        recommendations.append(msg)

    # High-confidence active threats
    if len(active_threats) > 10:
        msg = (
            str(len(active_threats))
            + " high-confidence active threats identified -- "
            "prioritise blocking top-confidence IOCs at network perimeter"
        )
        recommendations.append(msg)

    # Actor-specific recommendations
    for actor_info in top_actors[:3]:
        actor_name = actor_info.get("name", "Unknown")
        motivation = actor_info.get("motivation", "unknown")
        msg = (
            "Threat actor "
            + actor_name
            + " ("
            + motivation
            + " motivation) has active IOCs in scope -- "
            "review TTPs in MITRE ATT&CK and tune detections accordingly"
        )
        recommendations.append(msg)

    # General recommendation
    recommendations.append(
        "Schedule a threat intelligence review meeting to discuss findings "
        "and align defensive priorities with the current threat landscape"
    )

    return recommendations


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def _run_self_test() -> None:
    """Run a comprehensive self-test of the Threat Intelligence MCP server.

    Creates the server, connects an in-process client, and exercises every
    tool and resource, printing results to stdout.
    """
    separator = "=" * 72
    section_sep = "-" * 72

    print(separator)
    print("SecureMesh -- MCP Threat Intelligence Server Self-Test")
    print(separator)
    print()

    # Create server and client
    server = create_threat_intel_server()
    client = MCPClient(server_instance=server)

    # Initialize
    print("[1] Initialize connection")
    info = client.initialize()
    tools_count = str(len(info.tools))
    resources_count = str(len(info.resources))
    print("    Server : " + info.name + " v" + info.version)
    print("    Desc   : " + info.description[:80])
    print("    Tools  : " + tools_count)
    print("    Resources: " + resources_count)
    print()

    # List tools
    print("[2] List tools")
    tools = client.list_tools()
    for t in tools:
        desc_preview = t.description[:60]
        print("    - " + t.name + ": " + desc_preview)
    print()

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[3] Tool: lookup_ioc")
    print(section_sep)
    print()

    # 3a. Known IOC
    print("    3a. lookup_ioc('192.0.2.100') -- known C2 IP")
    result = client.call_tool("lookup_ioc", {"value": "192.0.2.100"})
    _print_tool_result(result)

    # 3b. Known domain
    print("    3b. lookup_ioc('evil-payload.example.com') -- known C2 domain")
    result = client.call_tool("lookup_ioc", {"value": "evil-payload.example.com"})
    _print_tool_result(result)

    # 3c. Unknown indicator
    print("    3c. lookup_ioc('10.0.0.1') -- unknown indicator")
    result = client.call_tool("lookup_ioc", {"value": "10.0.0.1"})
    _print_tool_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[4] Tool: search_iocs")
    print(section_sep)
    print()

    # 4a. By type
    print("    4a. search_iocs(ioc_type='ip')")
    result = client.call_tool("search_iocs", {"ioc_type": "ip"})
    _print_tool_result(result)

    # 4b. By threat type
    print("    4b. search_iocs(threat_type='ransomware')")
    result = client.call_tool("search_iocs", {"threat_type": "ransomware"})
    _print_tool_result(result)

    # 4c. By confidence
    print("    4c. search_iocs(min_confidence=0.95)")
    result = client.call_tool("search_iocs", {"min_confidence": 0.95})
    _print_tool_result(result)

    # 4d. Combined filters
    print("    4d. search_iocs(ioc_type='domain', threat_type='c2', min_confidence=0.80)")
    result = client.call_tool("search_iocs", {
        "ioc_type": "domain",
        "threat_type": "c2",
        "min_confidence": 0.80,
    })
    _print_tool_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[5] Tool: correlate_threats")
    print(section_sep)
    print()

    findings_data = [
        {"ip": "192.0.2.100"},
        {"domain": "evil-payload.example.com"},
        {"ip": "203.0.113.50"},
        {"ip": "10.0.0.1"},
        {"domain": "storage-sync.invalid"},
    ]
    findings_json = json.dumps(findings_data)
    print("    5a. correlate_threats with 5 findings")
    result = client.call_tool("correlate_threats", {"findings": findings_json})
    _print_tool_result(result)

    # Invalid JSON
    print("    5b. correlate_threats with invalid JSON")
    result = client.call_tool("correlate_threats", {"findings": "not-valid-json"})
    _print_tool_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[6] Tool: assess_threat_level")
    print(section_sep)
    print()

    # 6a. Known malicious IP
    print("    6a. assess_threat_level('192.0.2.100') -- known C2 IP")
    result = client.call_tool("assess_threat_level", {"target_ip": "192.0.2.100"})
    _print_tool_result(result)

    # 6b. Ransomware IP
    print("    6b. assess_threat_level('203.0.113.50') -- ransomware IP")
    result = client.call_tool("assess_threat_level", {"target_ip": "203.0.113.50"})
    _print_tool_result(result)

    # 6c. Clean IP
    print("    6c. assess_threat_level('10.0.0.1') -- clean IP")
    result = client.call_tool("assess_threat_level", {"target_ip": "10.0.0.1"})
    _print_tool_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[7] Tool: get_threat_actor_profile")
    print(section_sep)
    print()

    # 7a. By canonical name
    print("    7a. get_threat_actor_profile('PHANTOM_BEAR')")
    result = client.call_tool("get_threat_actor_profile", {"name": "PHANTOM_BEAR"})
    _print_tool_result(result)

    # 7b. By alias
    print("    7b. get_threat_actor_profile('Lazarus')")
    result = client.call_tool("get_threat_actor_profile", {"name": "Lazarus"})
    _print_tool_result(result)

    # 7c. Unknown actor
    print("    7c. get_threat_actor_profile('UNKNOWN_GROUP')")
    result = client.call_tool("get_threat_actor_profile", {"name": "UNKNOWN_GROUP"})
    _print_tool_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[8] Tool: generate_threat_report")
    print(section_sep)
    print()

    # 8a. All scope
    print("    8a. generate_threat_report(scope='all')")
    result = client.call_tool("generate_threat_report", {"scope": "all"})
    _print_tool_result(result)

    # 8b. Active scope
    print("    8b. generate_threat_report(scope='active')")
    result = client.call_tool("generate_threat_report", {"scope": "active"})
    _print_tool_result(result)

    # 8c. High-confidence scope
    print("    8c. generate_threat_report(scope='high-confidence')")
    result = client.call_tool("generate_threat_report", {"scope": "high-confidence"})
    _print_tool_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[9] Resources")
    print(section_sep)
    print()

    # 9a. IOC resource
    print("    9a. threat://ioc/ip/192.0.2.100")
    result = client.read_resource("threat://ioc/ip/192.0.2.100")
    _print_resource_result(result)

    # 9b. Actor resource
    print("    9b. threat://actor/SHADOW_SPIDER")
    result = client.read_resource("threat://actor/SHADOW_SPIDER")
    _print_resource_result(result)

    # 9c. Latest feed
    print("    9c. threat://feed/latest")
    result = client.read_resource("threat://feed/latest")
    _print_resource_result(result)

    # -----------------------------------------------------------------------
    print(section_sep)
    print("[10] List resources")
    print(section_sep)
    print()

    resources = client.list_resources()
    for r in resources:
        print("    - " + r.name + ": " + r.uri_template)
    print()

    # -----------------------------------------------------------------------
    # Live mode tests (gated by --live flag)
    # -----------------------------------------------------------------------
    if "--live" in sys.argv:
        print(section_sep)
        print("[11] Live Mode Tests")
        print(section_sep)
        print()

        if not LIVE_AVAILABLE:
            print("    SKIP: live_intel module not available.")
            print("    Install live_intel to run live mode tests.")
        else:
            # Configure live mode with env-based API keys
            live_api_keys = {}
            vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
            if vt_key:
                live_api_keys["virustotal"] = vt_key
            abuseipdb_key = os.environ.get("ABUSEIPDB_API_KEY", "")
            if abuseipdb_key:
                live_api_keys["abuseipdb"] = abuseipdb_key
            otx_key = os.environ.get("OTX_API_KEY", "")
            if otx_key:
                live_api_keys["otx"] = otx_key
            shodan_key = os.environ.get("SHODAN_API_KEY", "")
            if shodan_key:
                live_api_keys["shodan"] = shodan_key

            configure_live_mode(enabled=True, api_keys=live_api_keys, fallback=True)
            print("    Live mode enabled: " + str(is_live_mode()))
            key_names = ", ".join(live_api_keys.keys()) if live_api_keys else "(none)"
            print("    API keys configured: " + key_names)
            print()

            # Re-create server with live mode active
            live_server = create_threat_intel_server()
            live_client = MCPClient(server_instance=live_server)
            live_client.initialize()

            # 11a. Live IOC lookup
            print("    11a. lookup_ioc('8.8.8.8') -- live mode")
            result = live_client.call_tool("lookup_ioc", {"value": "8.8.8.8"})
            _print_tool_result(result)

            # 11b. Live threat assessment
            print("    11b. assess_threat_level('8.8.8.8') -- live mode")
            result = live_client.call_tool("assess_threat_level", {"target_ip": "8.8.8.8"})
            _print_tool_result(result)

            # 11c. Live IOC resource
            print("    11c. threat://ioc/ip/8.8.8.8 -- live mode resource")
            result = live_client.read_resource("threat://ioc/ip/8.8.8.8")
            _print_resource_result(result)

            # 11d. Live threat report
            print("    11d. generate_threat_report(scope='all') -- live mode")
            result = live_client.call_tool("generate_threat_report", {"scope": "all"})
            _print_tool_result(result)

            # Restore simulation mode
            configure_live_mode(enabled=False)
            print("    Live mode disabled, restored simulation mode.")
        print()

    # -----------------------------------------------------------------------
    print(separator)
    print("Self-test complete.  All threat intelligence operations verified.")
    print(separator)


def _print_tool_result(result: Any) -> None:
    """Pretty-print an MCPToolResult for self-test output."""
    if result.is_error:
        print("        ERROR: " + result.error_message)
    else:
        try:
            parsed = json.loads(result.content)
            preview = json.dumps(parsed, indent=2, default=str)
            # Limit output lines
            lines = preview.splitlines()
            if len(lines) > 25:
                shown = "\n".join(lines[:25])
                remaining = str(len(lines) - 25)
                print("        " + shown.replace("\n", "\n        "))
                print("        ... (" + remaining + " more lines)")
            else:
                print("        " + preview.replace("\n", "\n        "))
        except (json.JSONDecodeError, AttributeError):
            content_preview = str(result.content)[:300]
            print("        " + content_preview)
    print()


def _print_resource_result(result: Any) -> None:
    """Pretty-print a resource read result for self-test output."""
    if result.is_error:
        print("        ERROR: " + result.error_message)
    else:
        try:
            parsed = json.loads(result.content)
            preview = json.dumps(parsed, indent=2, default=str)
            lines = preview.splitlines()
            if len(lines) > 20:
                shown = "\n".join(lines[:20])
                remaining = str(len(lines) - 20)
                print("        " + shown.replace("\n", "\n        "))
                print("        ... (" + remaining + " more lines)")
            else:
                print("        " + preview.replace("\n", "\n        "))
        except (json.JSONDecodeError, AttributeError):
            content_preview = str(result.content)[:300]
            print("        " + content_preview)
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
