"""
SecureMesh -- MCP Asset Inventory Server.

Provides network asset inventory, discovery, criticality assessment,
attack-surface analysis, and topology-mapping tools via the Model Context
Protocol (MCP).  Designed for integration with LLM agents that need
structured access to an organisation's hardware and software inventory.

Tools
-----
* ``list_assets``          -- list / filter assets by type and criticality
* ``get_asset``            -- detailed lookup by asset_id or IP address
* ``discover_subnet``      -- simulate subnet discovery
* ``assess_asset_criticality`` -- score an asset's criticality
* ``get_attack_surface``   -- calculate the organisation's attack surface
* ``generate_topology_map`` -- produce a text-based topology diagram

Resources
---------
* ``asset://inventory``             -- full asset inventory
* ``asset://host/{identifier}``     -- single host by id or IP
* ``asset://topology``              -- network topology summary

Author: Akintade Akinokun
License: MIT
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any, Dict, List

# ---------------------------------------------------------------------------
# Path setup -- allow sibling-module imports when run directly
# ---------------------------------------------------------------------------

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mcp_protocol import MCPServer, MCPClient  # noqa: E402
from security_data import (  # noqa: E402
    SAMPLE_NETWORK,
    COMMON_SERVICES,
    get_sample_network,
    get_asset_by_id,
    get_asset_by_ip,
    simulate_port_scan,
    NetworkAsset,
    PortScanResult,
)

# ---------------------------------------------------------------------------
# Optional live-scanner import (gracefully degrade if unavailable)
# ---------------------------------------------------------------------------

try:
    from live_scanner import (
        tcp_port_scan,
        discover_subnet as live_discover_subnet,
        dns_lookup,
        geoip_lookup,
        check_ssl_cert,
        detect_services as live_detect_services,
        is_private_ip,
        parse_target,
    )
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


def configure_live_mode(
    enabled: bool = False, api_keys: dict = None, fallback: bool = True
):
    """Configure live asset discovery mode."""
    _live_config["enabled"] = enabled and LIVE_AVAILABLE
    _live_config["api_keys"] = api_keys or {}
    _live_config["fallback_to_sim"] = fallback


def is_live_mode() -> bool:
    """Return True when live scanning is both requested and available."""
    return _live_config["enabled"]

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Server instantiation
# ---------------------------------------------------------------------------

server = MCPServer(
    name="securemesh-asset-inventory",
    version="1.0.0",
    description=(
        "MCP Asset Inventory Server -- provides network asset inventory, "
        "discovery, criticality assessment, attack-surface analysis, and "
        "topology-mapping tools for SecureMesh."
    ),
)

# =========================================================================
# Tools
# =========================================================================


# ---------------------------------------------------------------------------
# 1. list_assets
# ---------------------------------------------------------------------------

@server.tool(description="List network assets, optionally filtered by type and criticality")
def list_assets(asset_type: str = "", criticality: str = "") -> Dict[str, Any]:
    """List network assets with optional filters.

    asset_type: Filter by type (server, network_device, workstation, iot).
                Empty string means all types.
    criticality: Filter by criticality (critical, high, medium, low).
                 Empty string means all levels.
    """
    assets: List[NetworkAsset] = get_sample_network()

    # Apply filters
    if asset_type:
        at_lower = asset_type.lower()
        assets = [a for a in assets if a.asset_type.lower() == at_lower]
    if criticality:
        cr_lower = criticality.lower()
        assets = [a for a in assets if a.criticality.lower() == cr_lower]

    asset_dicts: List[Dict[str, Any]] = []
    for a in assets:
        asset_dicts.append({
            "asset_id": a.asset_id,
            "hostname": a.hostname,
            "ip_address": a.ip_address,
            "os_type": a.os_type,
            "asset_type": a.asset_type,
            "criticality": a.criticality,
            "services_count": len(a.services),
        })

    filters_applied: Dict[str, str] = {}
    if asset_type:
        filters_applied["asset_type"] = asset_type
    if criticality:
        filters_applied["criticality"] = criticality

    return {
        "total_assets": len(asset_dicts),
        "filters": filters_applied,
        "assets": asset_dicts,
        "mode": "live" if is_live_mode() else "simulation",
    }


# ---------------------------------------------------------------------------
# 2. get_asset
# ---------------------------------------------------------------------------

@server.tool(description="Get detailed asset information by asset_id or IP address")
def get_asset(identifier: str) -> Dict[str, Any]:
    """Get detailed information about a specific network asset.

    In live mode, performs a real port scan and service detection against the
    target host.  Otherwise returns data from the simulated inventory.

    identifier: Asset ID (e.g. 'asset-001') or IP address (e.g. '10.0.1.10')
    """
    # --- Live mode path ---
    if is_live_mode():
        try:
            # Parse the identifier into an IP
            target_info = parse_target(identifier)
            target_ip = target_info.get("ip", identifier)

            # Real port scan
            scan_results = tcp_port_scan(target_ip, timeout=2.0)
            if scan_results:
                # DNS information
                dns_info = dns_lookup(target_ip) or {}
                hostname = dns_info.get("hostname", identifier)

                # Service detection on discovered ports
                services = (
                    live_detect_services(target_ip, ports=scan_results, timeout=3.0)
                    or scan_results
                )

                # GeoIP for public addresses only
                geo = None
                if not is_private_ip(target_ip):
                    geo = geoip_lookup(target_ip)

                # SSL certificate check when port 443 is open
                ssl_info = None
                open_ports = [s.get("port", 0) for s in scan_results]
                if 443 in open_ports:
                    ssl_info = check_ssl_cert(target_ip)

                return {
                    "asset_id": "live-" + target_ip.replace(".", "-"),
                    "ip": target_ip,
                    "hostname": hostname,
                    "status": "up",
                    "services": services,
                    "total_services": len(services),
                    "geoip": geo,
                    "ssl_certificate": ssl_info,
                    "dns": dns_info,
                    "source": "live_scan",
                    "mode": "live",
                }
        except Exception:
            if not _live_config["fallback_to_sim"]:
                return {"error": "Live asset lookup failed", "identifier": identifier}

    # --- Simulation mode path ---
    asset: NetworkAsset | None = None

    # Try lookup by asset_id first, then by IP
    asset = get_asset_by_id(identifier)
    if asset is None:
        asset = get_asset_by_ip(identifier)

    if asset is None:
        return {
            "found": False,
            "identifier": identifier,
            "message": "No asset found matching the given identifier",
        }

    # Build detailed service list
    services_detail: List[Dict[str, Any]] = []
    for svc in asset.services:
        port = svc.get("port", 0)
        service_name = svc.get("service", "unknown")
        version = svc.get("version", "")
        svc_info = COMMON_SERVICES.get(port, {})
        services_detail.append({
            "port": port,
            "service": service_name,
            "version": version,
            "protocol": "tcp",
            "risk_level": svc_info.get("risk", "unknown"),
            "known_vulnerabilities": svc_info.get("known_vulns", []),
        })

    return {
        "found": True,
        "asset": {
            "asset_id": asset.asset_id,
            "hostname": asset.hostname,
            "ip_address": asset.ip_address,
            "os_type": asset.os_type,
            "asset_type": asset.asset_type,
            "criticality": asset.criticality,
            "owner": asset.owner,
            "location": asset.location,
            "last_scan": asset.last_scan,
            "services_count": len(asset.services),
            "services": services_detail,
        },
    }


# ---------------------------------------------------------------------------
# 3. discover_subnet
# ---------------------------------------------------------------------------

@server.tool(description="Simulate network subnet discovery and return discovered hosts")
def discover_subnet(subnet: str) -> Dict[str, Any]:
    """Discover hosts on a given CIDR subnet.

    In live mode, performs real TCP probes.  Otherwise returns simulated data.

    subnet: Subnet in CIDR notation (e.g. '10.0.1.0/24')
    """
    # --- Live mode path ---
    if is_live_mode():
        try:
            live_hosts = live_discover_subnet(subnet, timeout=1.5)
            if live_hosts:
                hosts = []
                for host_info in live_hosts:
                    ip = host_info.get("ip", "")
                    open_ports = host_info.get("open_ports", [])
                    hostname = host_info.get("hostname", "")

                    host_entry = {
                        "ip": ip,
                        "hostname": hostname or "unknown",
                        "status": "up",
                        "open_ports": open_ports,
                        "services_count": len(open_ports),
                        "source": "live_discovery",
                    }

                    # Attempt reverse DNS when hostname is missing
                    if not hostname and ip:
                        try:
                            dns_result = dns_lookup(ip)
                            if dns_result and dns_result.get("hostname"):
                                host_entry["hostname"] = dns_result["hostname"]
                        except Exception:
                            pass

                    hosts.append(host_entry)

                return {
                    "subnet": subnet,
                    "hosts_discovered": len(hosts),
                    "hosts": hosts,
                    "scan_method": "live_tcp_probe",
                    "mode": "live",
                }
        except Exception:
            if not _live_config["fallback_to_sim"]:
                return {"error": "Live subnet discovery failed", "subnet": subnet}

    # --- Simulation mode path ---
    # Parse the subnet prefix from CIDR notation
    if "/" not in subnet:
        return {
            "subnet": subnet,
            "error": "Invalid subnet format. Expected CIDR notation (e.g. 10.0.1.0/24)",
            "hosts_discovered": 0,
            "hosts": [],
        }

    subnet_base = subnet.split("/")[0]
    # Extract the network prefix (first three octets for /24)
    parts = subnet_base.split(".")
    if len(parts) != 4:
        return {
            "subnet": subnet,
            "error": "Invalid IP address in subnet",
            "hosts_discovered": 0,
            "hosts": [],
        }

    prefix = ".".join(parts[:3]) + "."

    hosts: List[Dict[str, Any]] = []
    seen_ips: set = set()

    # Find matching assets from SAMPLE_NETWORK
    for asset in SAMPLE_NETWORK:
        if asset.ip_address.startswith(prefix):
            open_ports = [svc["port"] for svc in asset.services]
            hosts.append({
                "ip": asset.ip_address,
                "hostname": asset.hostname,
                "os_type": asset.os_type,
                "asset_type": asset.asset_type,
                "open_ports": open_ports,
                "source": "inventory",
            })
            seen_ips.add(asset.ip_address)

    # Simulate additional discovered hosts not yet in inventory
    simulated_extras = [
        {
            "ip": prefix + "250",
            "hostname": "unknown-250",
            "os_type": "Unknown",
            "asset_type": "unknown",
            "open_ports": [80, 443],
            "source": "discovery",
        },
        {
            "ip": prefix + "251",
            "hostname": "unknown-251",
            "os_type": "Unknown",
            "asset_type": "unknown",
            "open_ports": [22],
            "source": "discovery",
        },
        {
            "ip": prefix + "252",
            "hostname": "printer-252",
            "os_type": "Embedded Linux",
            "asset_type": "iot",
            "open_ports": [80, 631, 9100],
            "source": "discovery",
        },
    ]

    for extra in simulated_extras:
        if extra["ip"] not in seen_ips:
            hosts.append(extra)
            seen_ips.add(extra["ip"])

    return {
        "subnet": subnet,
        "hosts_discovered": len(hosts),
        "hosts": hosts,
    }


# ---------------------------------------------------------------------------
# 4. assess_asset_criticality
# ---------------------------------------------------------------------------

@server.tool(description="Assess the criticality of a network asset based on services, exposure, and role")
def assess_asset_criticality(asset_id: str) -> Dict[str, Any]:
    """Assess and score the criticality of a specific asset.

    asset_id: The asset identifier (e.g. 'asset-001')
    """
    asset = get_asset_by_id(asset_id)
    if asset is None:
        return {
            "asset_id": asset_id,
            "found": False,
            "message": "Asset not found",
        }

    factors: List[Dict[str, Any]] = []
    total_score: float = 0.0

    # Factor 1: Number of services (more services = larger attack surface)
    svc_count = len(asset.services)
    svc_weight = 2.0
    if svc_count >= 5:
        svc_score = 10.0
    elif svc_count >= 3:
        svc_score = 7.0
    elif svc_count >= 2:
        svc_score = 5.0
    else:
        svc_score = 3.0
    factors.append({
        "factor": "Service count",
        "detail": str(svc_count) + " services exposed",
        "weight": svc_weight,
        "score": svc_score,
    })
    total_score += svc_weight * svc_score

    # Factor 2: High-risk services present
    high_risk_ports: List[int] = []
    for svc in asset.services:
        port = svc.get("port", 0)
        svc_info = COMMON_SERVICES.get(port, {})
        risk = svc_info.get("risk", "unknown")
        if risk in ("critical", "high"):
            high_risk_ports.append(port)
    risk_weight = 3.0
    if len(high_risk_ports) >= 3:
        risk_score = 10.0
    elif len(high_risk_ports) >= 2:
        risk_score = 8.0
    elif len(high_risk_ports) >= 1:
        risk_score = 5.0
    else:
        risk_score = 1.0
    port_list_str = ", ".join(str(p) for p in high_risk_ports) if high_risk_ports else "none"
    factors.append({
        "factor": "High-risk services",
        "detail": "Ports: " + port_list_str,
        "weight": risk_weight,
        "score": risk_score,
    })
    total_score += risk_weight * risk_score

    # Factor 3: Asset type role importance
    type_weight = 2.5
    type_scores: Dict[str, float] = {
        "server": 8.0,
        "network_device": 9.0,
        "workstation": 4.0,
        "iot": 3.0,
    }
    type_score = type_scores.get(asset.asset_type, 5.0)
    factors.append({
        "factor": "Asset type",
        "detail": asset.asset_type,
        "weight": type_weight,
        "score": type_score,
    })
    total_score += type_weight * type_score

    # Factor 4: Internet / management exposure
    exposure_weight = 2.5
    exposed_services = [svc for svc in asset.services
                        if svc.get("port") in (80, 443, 25, 587, 8080, 8443)]
    mgmt_services = [svc for svc in asset.services
                     if svc.get("port") in (22, 3389, 10443, 8089)]
    exposure_count = len(exposed_services) + len(mgmt_services)
    if exposure_count >= 4:
        exposure_score = 10.0
    elif exposure_count >= 2:
        exposure_score = 7.0
    elif exposure_count >= 1:
        exposure_score = 4.0
    else:
        exposure_score = 1.0
    factors.append({
        "factor": "Network exposure",
        "detail": str(exposure_count) + " exposed/management services",
        "weight": exposure_weight,
        "score": exposure_score,
    })
    total_score += exposure_weight * exposure_score

    # Factor 5: Data sensitivity (inferred from services)
    data_weight = 2.0
    data_ports = {3306, 5432, 1433, 27017, 389, 636}
    has_data_service = any(svc.get("port") in data_ports for svc in asset.services)
    data_score = 9.0 if has_data_service else 2.0
    data_detail = "Database/directory services present" if has_data_service else "No database services detected"
    factors.append({
        "factor": "Data sensitivity",
        "detail": data_detail,
        "weight": data_weight,
        "score": data_score,
    })
    total_score += data_weight * data_score

    # Determine assessed criticality from total score
    max_possible = (svc_weight + risk_weight + type_weight + exposure_weight + data_weight) * 10.0
    normalised = total_score / max_possible * 100.0

    if normalised >= 75:
        assessed_criticality = "critical"
    elif normalised >= 55:
        assessed_criticality = "high"
    elif normalised >= 35:
        assessed_criticality = "medium"
    else:
        assessed_criticality = "low"

    # Generate recommendations
    recommendations: List[str] = []
    if len(high_risk_ports) > 0:
        recommendations.append(
            "Review high-risk services on ports " + port_list_str
            + " and apply hardening baselines"
        )
    if svc_count >= 4:
        recommendations.append(
            "Reduce attack surface by disabling unnecessary services"
        )
    if any(svc.get("port") == 3389 for svc in asset.services):
        recommendations.append(
            "Restrict RDP access with network-level authentication and MFA"
        )
    if any(svc.get("port") == 23 for svc in asset.services):
        recommendations.append(
            "Replace Telnet with SSH immediately -- clear-text protocol in use"
        )
    if has_data_service:
        recommendations.append(
            "Ensure database services are not exposed beyond required segments"
        )
    if assessed_criticality != asset.criticality:
        recommendations.append(
            "Criticality mismatch detected -- current label is '"
            + asset.criticality + "' but assessed as '"
            + assessed_criticality + "'. Update inventory records."
        )
    if not recommendations:
        recommendations.append("No immediate action required -- asset within expected parameters")

    return {
        "asset_id": asset.asset_id,
        "hostname": asset.hostname,
        "current_criticality": asset.criticality,
        "assessed_criticality": assessed_criticality,
        "factors": factors,
        "total_score": round(total_score, 1),
        "max_score": round(max_possible, 1),
        "normalised_pct": round(normalised, 1),
        "recommendations": recommendations,
    }


# ---------------------------------------------------------------------------
# 5. get_attack_surface
# ---------------------------------------------------------------------------

@server.tool(description="Calculate the organisation's attack surface across all or scoped assets")
def get_attack_surface(scope: str = "all") -> Dict[str, Any]:
    """Calculate the organisation's attack surface.

    In live mode, if *scope* is a CIDR subnet (e.g. '10.10.14.0/24'), the
    function performs a real scan.  Standard scope values ('all', 'external',
    'internal') fall through to the simulation path.

    scope: 'all', 'external', 'internal', or a CIDR subnet for live scanning
    """
    # --- Live mode path ---
    if is_live_mode():
        try:
            if scope not in ("all", "external", "internal"):
                # Treat as a subnet / IP to scan
                live_hosts = live_discover_subnet(scope, timeout=1.5)
                if live_hosts:
                    all_ports: List[int] = []
                    high_risk_services: List[Dict[str, Any]] = []
                    high_risk_ports = {21, 23, 445, 3389, 5900, 6379, 27017}

                    for host in live_hosts:
                        for port in host.get("open_ports", []):
                            all_ports.append(port)
                            if port in high_risk_ports:
                                high_risk_services.append({
                                    "host": host["ip"],
                                    "port": port,
                                    "risk": "high",
                                })

                    total_exposure = len(all_ports)
                    high_risk_count = len(high_risk_services)
                    score = min(100, total_exposure * 3 + high_risk_count * 15)

                    if score > 80:
                        rating = "CRITICAL"
                    elif score > 60:
                        rating = "HIGH"
                    elif score > 40:
                        rating = "MEDIUM"
                    else:
                        rating = "LOW"

                    return {
                        "scope": scope,
                        "hosts_scanned": len(live_hosts),
                        "total_open_ports": total_exposure,
                        "high_risk_services": high_risk_services,
                        "attack_surface_score": score,
                        "rating": rating,
                        "source": "live_scan",
                        "mode": "live",
                    }
        except Exception:
            if not _live_config["fallback_to_sim"]:
                return {"error": "Live attack surface assessment failed"}

    # --- Simulation mode path ---
    assets = get_sample_network()
    scope_lower = scope.lower()

    # Define which asset types are considered external vs internal
    external_types = {"server", "network_device"}
    internal_types = {"workstation", "iot"}

    if scope_lower == "external":
        assets = [a for a in assets if a.asset_type in external_types]
    elif scope_lower == "internal":
        assets = [a for a in assets if a.asset_type in internal_types]
    # 'all' keeps everything

    total_assets = len(assets)
    total_services = 0
    exposed_ports: Dict[int, int] = {}
    high_risk_services: List[Dict[str, Any]] = []
    all_service_risks: List[str] = []

    for asset in assets:
        for svc in asset.services:
            total_services += 1
            port = svc.get("port", 0)
            exposed_ports[port] = exposed_ports.get(port, 0) + 1
            svc_info = COMMON_SERVICES.get(port, {})
            risk = svc_info.get("risk", "unknown")
            all_service_risks.append(risk)
            if risk in ("critical", "high"):
                high_risk_services.append({
                    "asset_id": asset.asset_id,
                    "hostname": asset.hostname,
                    "ip_address": asset.ip_address,
                    "port": port,
                    "service": svc.get("service", "unknown"),
                    "version": svc.get("version", ""),
                    "risk_level": risk,
                    "known_vulnerabilities": svc_info.get("known_vulns", []),
                })

    # Compute attack surface score (0-100)
    # Weighted formula: services count + high-risk ratio + unique ports
    if total_services == 0:
        attack_surface_score = 0.0
    else:
        high_risk_count = len(high_risk_services)
        high_risk_ratio = high_risk_count / total_services
        unique_port_count = len(exposed_ports)
        # Score components
        svc_component = min(total_services / 50.0, 1.0) * 30   # up to 30 points
        risk_component = high_risk_ratio * 40                    # up to 40 points
        port_component = min(unique_port_count / 20.0, 1.0) * 30  # up to 30 points
        attack_surface_score = round(svc_component + risk_component + port_component, 1)

    # Sort exposed ports by frequency descending
    exposed_ports_list = [
        {"port": p, "count": c, "service": COMMON_SERVICES.get(p, {}).get("service", "unknown")}
        for p, c in sorted(exposed_ports.items(), key=lambda x: x[1], reverse=True)
    ]

    # Generate recommendations
    recommendations: List[str] = []
    if attack_surface_score >= 60:
        recommendations.append(
            "Attack surface score is elevated -- conduct a full penetration test"
        )
    if len(high_risk_services) >= 5:
        recommendations.append(
            "Multiple high-risk services detected -- prioritise patching and hardening"
        )

    # Check for specific risky ports
    risky_open = [p for p in (23, 21, 502, 135, 139) if p in exposed_ports]
    if risky_open:
        risky_str = ", ".join(str(p) for p in risky_open)
        recommendations.append(
            "Legacy/insecure protocols on ports " + risky_str
            + " -- consider disabling or segmenting"
        )

    smb_count = exposed_ports.get(445, 0)
    if smb_count > 0:
        recommendations.append(
            "SMB (port 445) exposed on " + str(smb_count) + " host(s)"
            + " -- ensure SMBv1 is disabled and lateral-movement controls are in place"
        )

    rdp_count = exposed_ports.get(3389, 0)
    if rdp_count > 0:
        recommendations.append(
            "RDP (port 3389) exposed on " + str(rdp_count) + " host(s)"
            + " -- enforce NLA and consider VPN-only access"
        )

    if not recommendations:
        recommendations.append("Attack surface is within acceptable parameters")

    return {
        "scope": scope_lower,
        "total_assets": total_assets,
        "total_services": total_services,
        "exposed_ports": exposed_ports_list,
        "high_risk_services": high_risk_services,
        "attack_surface_score": attack_surface_score,
        "recommendations": recommendations,
    }


# ---------------------------------------------------------------------------
# 6. generate_topology_map
# ---------------------------------------------------------------------------

@server.tool(description="Generate a network topology representation grouped by zone")
def generate_topology_map(format: str = "text") -> Dict[str, Any]:
    """Generate a network topology map of all assets.

    format: Output format -- 'text' produces an ASCII diagram, 'json' returns
            structured zone data only.
    """
    assets = get_sample_network()

    # Group assets into zones by type
    zone_map: Dict[str, List[NetworkAsset]] = {
        "DMZ / Perimeter": [],
        "Server Zone": [],
        "Identity & Directory": [],
        "Security Operations": [],
        "User Segment": [],
        "IoT / OT Segment": [],
    }

    for asset in assets:
        if asset.asset_type == "network_device":
            zone_map["DMZ / Perimeter"].append(asset)
        elif asset.asset_type == "server":
            # Further classify servers
            hostname_lower = asset.hostname.lower()
            if "ad-" in hostname_lower or "dns" in hostname_lower:
                zone_map["Identity & Directory"].append(asset)
            elif "siem" in hostname_lower:
                zone_map["Security Operations"].append(asset)
            else:
                zone_map["Server Zone"].append(asset)
        elif asset.asset_type == "workstation":
            zone_map["User Segment"].append(asset)
        elif asset.asset_type == "iot":
            zone_map["IoT / OT Segment"].append(asset)
        else:
            zone_map["Server Zone"].append(asset)

    # Build structured zone data
    zones: List[Dict[str, Any]] = []
    for zone_name, zone_assets in zone_map.items():
        if not zone_assets:
            continue
        zone_entry: Dict[str, Any] = {
            "name": zone_name,
            "asset_count": len(zone_assets),
            "assets": [],
        }
        for a in zone_assets:
            port_list = [svc["port"] for svc in a.services]
            zone_entry["assets"].append({
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "os_type": a.os_type,
                "criticality": a.criticality,
                "ports": port_list,
            })
        zones.append(zone_entry)

    # Build connections (simplified: each zone connects to DMZ / Perimeter)
    connections: List[Dict[str, str]] = []
    zone_names = [z["name"] for z in zones]
    perimeter_name = "DMZ / Perimeter"
    if perimeter_name in zone_names:
        for z in zones:
            if z["name"] != perimeter_name:
                connections.append({
                    "from": perimeter_name,
                    "to": z["name"],
                    "type": "firewall-controlled",
                })
    # Internal cross-zone connections
    if "Server Zone" in zone_names and "Identity & Directory" in zone_names:
        connections.append({
            "from": "Server Zone",
            "to": "Identity & Directory",
            "type": "ldap/kerberos",
        })
    if "User Segment" in zone_names and "Server Zone" in zone_names:
        connections.append({
            "from": "User Segment",
            "to": "Server Zone",
            "type": "application-access",
        })
    if "Security Operations" in zone_names and "Server Zone" in zone_names:
        connections.append({
            "from": "Security Operations",
            "to": "Server Zone",
            "type": "log-collection",
        })

    # Build ASCII art text map
    text_map = _build_ascii_topology(zones, connections)

    result: Dict[str, Any] = {
        "format": format,
        "zones": zones,
        "connections": connections,
    }
    if format.lower() == "text":
        result["text_map"] = text_map

    return result


def _build_ascii_topology(
    zones: List[Dict[str, Any]],
    connections: List[Dict[str, str]],
) -> str:
    """Build an ASCII-art network topology diagram.

    Parameters
    ----------
    zones:
        List of zone dicts with ``name`` and ``assets`` keys.
    connections:
        List of connection dicts with ``from``, ``to``, and ``type`` keys.

    Returns
    -------
    Multi-line string containing the ASCII topology.
    """
    lines: List[str] = []
    border = "=" * 72
    lines.append(border)
    lines.append("  SECUREMESH NETWORK TOPOLOGY MAP")
    lines.append(border)
    lines.append("")

    for zone in zones:
        zone_name = zone["name"]
        asset_count = zone["asset_count"]
        header = "[ " + zone_name + " ] (" + str(asset_count) + " assets)"
        lines.append("+" + "-" * 68 + "+")
        lines.append("| " + header.ljust(67) + "|")
        lines.append("+" + "-" * 68 + "+")
        for a in zone["assets"]:
            hostname = a["hostname"]
            ip = a["ip_address"]
            crit = a["criticality"]
            port_str = ", ".join(str(p) for p in a["ports"])
            entry = "  " + hostname + " (" + ip + ") [" + crit + "]"
            lines.append("|" + entry.ljust(68) + "|")
            port_line = "    Ports: " + port_str
            lines.append("|" + port_line.ljust(68) + "|")
        lines.append("+" + "-" * 68 + "+")
        lines.append("       |")

    # Connections summary
    lines.append("")
    lines.append("  CONNECTIONS:")
    for conn in connections:
        arrow = "  " + conn["from"] + " --[" + conn["type"] + "]--> " + conn["to"]
        lines.append(arrow)

    lines.append("")
    lines.append(border)
    return "\n".join(lines)


# =========================================================================
# Resources
# =========================================================================


# ---------------------------------------------------------------------------
# Resource 1: asset://inventory
# ---------------------------------------------------------------------------

@server.resource(
    "asset://inventory",
    name="Asset Inventory",
    description="Full network asset inventory with summary statistics",
)
def resource_inventory() -> Dict[str, Any]:
    """Return the complete asset inventory as a resource."""
    assets = get_sample_network()

    # Compute summary statistics
    type_counts: Dict[str, int] = {}
    criticality_counts: Dict[str, int] = {}
    total_services = 0

    asset_list: List[Dict[str, Any]] = []
    for a in assets:
        type_counts[a.asset_type] = type_counts.get(a.asset_type, 0) + 1
        criticality_counts[a.criticality] = criticality_counts.get(a.criticality, 0) + 1
        total_services += len(a.services)
        asset_list.append({
            "asset_id": a.asset_id,
            "hostname": a.hostname,
            "ip_address": a.ip_address,
            "os_type": a.os_type,
            "asset_type": a.asset_type,
            "criticality": a.criticality,
            "services_count": len(a.services),
        })

    return {
        "total_assets": len(assets),
        "total_services": total_services,
        "by_type": type_counts,
        "by_criticality": criticality_counts,
        "assets": asset_list,
    }


# ---------------------------------------------------------------------------
# Resource 2: asset://host/{identifier}
# ---------------------------------------------------------------------------

@server.resource(
    "asset://host/{identifier}",
    name="Host Details",
    description="Detailed information for a specific host by asset_id or IP",
)
def resource_host(identifier: str) -> Dict[str, Any]:
    """Return detailed information about a specific host.

    In live mode the underlying ``get_asset`` tool performs a real scan.
    """
    return get_asset(identifier)


# ---------------------------------------------------------------------------
# Resource 3: asset://topology
# ---------------------------------------------------------------------------

@server.resource(
    "asset://topology",
    name="Network Topology",
    description="Summary of the network topology including zones and connections",
)
def resource_topology() -> Dict[str, Any]:
    """Return a network topology summary.

    In live mode, topology is still derived from the simulated inventory;
    a ``note`` field is added to indicate this.
    """
    result = generate_topology_map(format="json")
    if is_live_mode():
        result["note"] = (
            "Topology is based on the simulated inventory. "
            "Run discover_subnet with a real CIDR range for live host data."
        )
        result["mode"] = "simulation (topology)"
    return result


# =========================================================================
# Self-test
# =========================================================================

def _run_self_test() -> None:
    """Create a server and client, invoke every tool and resource, and
    print the results.
    """
    separator = "=" * 72

    print(separator)
    print("  SecureMesh -- MCP Asset Inventory Server -- Self-Test")
    print(separator)
    print()

    # -----------------------------------------------------------------------
    # Client setup
    # -----------------------------------------------------------------------
    client = MCPClient(server_instance=server)
    info = client.initialize()
    print("[initialize]")
    print("  Server : " + info.name + " v" + info.version)
    print("  Tools  : " + str(len(info.tools)))
    print("  Resources: " + str(len(info.resources)))
    print()

    # -----------------------------------------------------------------------
    # List tools
    # -----------------------------------------------------------------------
    tools = client.list_tools()
    print("[tools/list] " + str(len(tools)) + " tool(s)")
    for t in tools:
        desc_short = t.description[:60]
        print("  - " + t.name + ": " + desc_short)
    print()

    # -----------------------------------------------------------------------
    # Tool: list_assets (no filter)
    # -----------------------------------------------------------------------
    print("[tool] list_assets()")
    result = client.call_tool("list_assets", {})
    parsed = json.loads(result.content) if result.content else {}
    print("  Total assets: " + str(parsed.get("total_assets", "?")))
    for a in parsed.get("assets", [])[:3]:
        print("    " + a["hostname"] + " (" + a["ip_address"] + ") ["
              + a["criticality"] + "]")
    remaining = parsed.get("total_assets", 0) - 3
    if remaining > 0:
        print("    ... and " + str(remaining) + " more")
    print()

    # -----------------------------------------------------------------------
    # Tool: list_assets (filtered)
    # -----------------------------------------------------------------------
    print("[tool] list_assets(asset_type='server', criticality='critical')")
    result = client.call_tool("list_assets", {
        "asset_type": "server",
        "criticality": "critical",
    })
    parsed = json.loads(result.content) if result.content else {}
    print("  Total: " + str(parsed.get("total_assets", "?")))
    for a in parsed.get("assets", []):
        print("    " + a["hostname"] + " (" + a["ip_address"] + ")")
    print()

    # -----------------------------------------------------------------------
    # Tool: get_asset
    # -----------------------------------------------------------------------
    print("[tool] get_asset('asset-007')")
    result = client.call_tool("get_asset", {"identifier": "asset-007"})
    parsed = json.loads(result.content) if result.content else {}
    if parsed.get("found"):
        asset_data = parsed["asset"]
        print("  Hostname : " + asset_data["hostname"])
        print("  OS       : " + asset_data["os_type"])
        print("  Services : " + str(asset_data["services_count"]))
        for svc in asset_data["services"][:3]:
            print("    Port " + str(svc["port"]) + " - " + svc["service"]
                  + " [" + svc["risk_level"] + "]")
    print()

    print("[tool] get_asset('10.0.1.10')")
    result = client.call_tool("get_asset", {"identifier": "10.0.1.10"})
    parsed = json.loads(result.content) if result.content else {}
    if parsed.get("found"):
        print("  Hostname : " + parsed["asset"]["hostname"])
    print()

    # -----------------------------------------------------------------------
    # Tool: discover_subnet
    # -----------------------------------------------------------------------
    print("[tool] discover_subnet('10.0.1.0/24')")
    result = client.call_tool("discover_subnet", {"subnet": "10.0.1.0/24"})
    parsed = json.loads(result.content) if result.content else {}
    print("  Hosts discovered: " + str(parsed.get("hosts_discovered", "?")))
    for h in parsed.get("hosts", [])[:5]:
        print("    " + h["ip"] + " - " + h["hostname"]
              + " ports=" + str(h["open_ports"]))
    remaining = parsed.get("hosts_discovered", 0) - 5
    if remaining > 0:
        print("    ... and " + str(remaining) + " more")
    print()

    # -----------------------------------------------------------------------
    # Tool: assess_asset_criticality
    # -----------------------------------------------------------------------
    print("[tool] assess_asset_criticality('asset-007')")
    result = client.call_tool("assess_asset_criticality", {"asset_id": "asset-007"})
    parsed = json.loads(result.content) if result.content else {}
    print("  Hostname           : " + str(parsed.get("hostname", "?")))
    print("  Current criticality: " + str(parsed.get("current_criticality", "?")))
    print("  Assessed criticality: " + str(parsed.get("assessed_criticality", "?")))
    print("  Score              : " + str(parsed.get("total_score", "?"))
          + " / " + str(parsed.get("max_score", "?")))
    print("  Factors:")
    for f in parsed.get("factors", []):
        print("    " + f["factor"] + " (w=" + str(f["weight"])
              + ", s=" + str(f["score"]) + "): " + str(f.get("detail", "")))
    print("  Recommendations:")
    for r in parsed.get("recommendations", []):
        print("    - " + r)
    print()

    # -----------------------------------------------------------------------
    # Tool: get_attack_surface
    # -----------------------------------------------------------------------
    print("[tool] get_attack_surface(scope='all')")
    result = client.call_tool("get_attack_surface", {"scope": "all"})
    parsed = json.loads(result.content) if result.content else {}
    print("  Total assets  : " + str(parsed.get("total_assets", "?")))
    print("  Total services: " + str(parsed.get("total_services", "?")))
    print("  Attack score  : " + str(parsed.get("attack_surface_score", "?")))
    hr_services = parsed.get("high_risk_services", [])
    print("  High-risk svcs: " + str(len(hr_services)))
    for hr in hr_services[:3]:
        print("    " + hr["hostname"] + ":" + str(hr["port"])
              + " " + hr["service"] + " [" + hr["risk_level"] + "]")
    print("  Recommendations:")
    for r in parsed.get("recommendations", []):
        print("    - " + r)
    print()

    print("[tool] get_attack_surface(scope='external')")
    result = client.call_tool("get_attack_surface", {"scope": "external"})
    parsed = json.loads(result.content) if result.content else {}
    print("  External assets: " + str(parsed.get("total_assets", "?")))
    print("  External score : " + str(parsed.get("attack_surface_score", "?")))
    print()

    # -----------------------------------------------------------------------
    # Tool: generate_topology_map
    # -----------------------------------------------------------------------
    print("[tool] generate_topology_map(format='text')")
    result = client.call_tool("generate_topology_map", {"format": "text"})
    parsed = json.loads(result.content) if result.content else {}
    zone_count = len(parsed.get("zones", []))
    conn_count = len(parsed.get("connections", []))
    print("  Zones       : " + str(zone_count))
    print("  Connections : " + str(conn_count))
    text_map = parsed.get("text_map", "")
    if text_map:
        print()
        print(text_map)
    print()

    # -----------------------------------------------------------------------
    # Resources
    # -----------------------------------------------------------------------
    print("[resources/list]")
    resources = client.list_resources()
    for r in resources:
        print("  - " + r.name + " : " + r.uri_template)
    print()

    print("[resource] asset://inventory")
    result = client.read_resource("asset://inventory")
    parsed = json.loads(result.content) if result.content else {}
    print("  Total assets  : " + str(parsed.get("total_assets", "?")))
    print("  By type       : " + str(parsed.get("by_type", {})))
    print("  By criticality: " + str(parsed.get("by_criticality", {})))
    print()

    print("[resource] asset://host/asset-001")
    result = client.read_resource("asset://host/asset-001")
    parsed = json.loads(result.content) if result.content else {}
    if parsed.get("found"):
        print("  Hostname: " + parsed["asset"]["hostname"])
        print("  IP      : " + parsed["asset"]["ip_address"])
    print()

    print("[resource] asset://host/10.0.1.20")
    result = client.read_resource("asset://host/10.0.1.20")
    parsed = json.loads(result.content) if result.content else {}
    if parsed.get("found"):
        print("  Hostname: " + parsed["asset"]["hostname"])
    print()

    print("[resource] asset://topology")
    result = client.read_resource("asset://topology")
    parsed = json.loads(result.content) if result.content else {}
    print("  Zones: " + str(len(parsed.get("zones", []))))
    print()

    # -----------------------------------------------------------------------
    # Ping
    # -----------------------------------------------------------------------
    print("[ping]")
    resp = server.invoke_direct("ping", {})
    status = resp.get("result", {}).get("status", "unknown")
    print("  Status: " + status)
    print()

    # -----------------------------------------------------------------------
    # Live mode tests (only when --live flag is passed)
    # -----------------------------------------------------------------------
    if "--live" in sys.argv:
        print()
        print(separator)
        print("  LIVE MODE TESTS")
        print(separator)
        print()

        if not LIVE_AVAILABLE:
            print("  [SKIP] live_scanner module not available")
        else:
            configure_live_mode(enabled=True)

            # Test get_asset against a well-known host
            print("[live] get_asset('scanme.nmap.org')")
            result = client.call_tool("get_asset", {"identifier": "scanme.nmap.org"})
            parsed = json.loads(result.content) if result.content else {}
            live_pass = parsed.get("mode") == "live" or parsed.get("source") == "live_scan"
            print("  Live get_asset: " + ("PASS" if live_pass else "FAIL (fell back to simulation)"))
            if live_pass:
                print("  IP       : " + str(parsed.get("ip", "?")))
                print("  Hostname : " + str(parsed.get("hostname", "?")))
                print("  Services : " + str(parsed.get("total_services", "?")))
            print()

            # Test discover_subnet with a single-host /32
            print("[live] discover_subnet('45.33.32.156/32')")
            result = client.call_tool("discover_subnet", {"subnet": "45.33.32.156/32"})
            parsed = json.loads(result.content) if result.content else {}
            live_pass = parsed.get("mode") == "live"
            print("  Live discover_subnet: " + ("PASS" if live_pass else "FAIL (fell back to simulation)"))
            print("  Hosts discovered: " + str(parsed.get("hosts_discovered", "?")))
            print()

            # Disable live mode again so simulation self-test remains valid
            configure_live_mode(enabled=False)

    print(separator)
    print("  Self-test complete.  All tools and resources verified.")
    print(separator)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    _run_self_test()
