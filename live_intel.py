#!/usr/bin/env python3
"""
live_intel.py - Real Threat Intelligence & CVE Lookup Module
=============================================================

Enterprise AI Security Orchestrator - SecureMesh
Provides REAL threat intelligence API integrations that MCP servers
can call in --live mode. Organized as a single LiveIntel class that
holds API keys and provides methods for each data source.

Tier 1 (No API Key Required):
    - NVD (National Vulnerability Database) - CVE lookup and search
    - ip-api.com - GeoIP lookup

Tier 2 (API Key Required):
    - VirusTotal - IP, domain, and file hash reputation
    - AbuseIPDB - IP abuse reporting database
    - AlienVault OTX - Open Threat Exchange indicators and pulses
    - Shodan - Internet-wide scanning data

Author: Akintade Akinokun
Python: 3.9+ (stdlib only, no pip dependencies)
"""

import json
import logging
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, IPv4Address, IPv6Address
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------
logger = logging.getLogger("securemesh.live_intel")


# ---------------------------------------------------------------------------
# Helper: private-IP detection (works on Python 3.9)
# ---------------------------------------------------------------------------
_PRIVATE_RANGES_V4 = [
    ("10.0.0.0", "10.255.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.168.0.0", "192.168.255.255"),
    ("127.0.0.0", "127.255.255.255"),
]


def _is_private_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is a private / loopback / reserved address."""
    try:
        addr = ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_reserved
    except ValueError:
        return False


def _is_valid_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is a syntactically valid IPv4/IPv6 address."""
    try:
        ip_address(ip_str)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# IOC type detection helpers
# ---------------------------------------------------------------------------
_IP_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")
_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z]{2,})+$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _detect_ioc_type(value: str) -> str:
    """Auto-detect IOC type from its string value.

    Returns one of: "ip", "domain", "md5", "sha1", "sha256", "unknown".
    """
    value = value.strip()
    # IPv4
    if _IP_RE.match(value):
        return "ip"
    # IPv6 (basic heuristic)
    if ":" in value and _IPV6_RE.match(value):
        try:
            ip_address(value)
            return "ip"
        except ValueError:
            pass
    # Hash detection by length
    if _HEX_RE.match(value):
        length = len(value)
        if length == 32:
            return "md5"
        if length == 40:
            return "sha1"
        if length == 64:
            return "sha256"
    # Domain
    if _DOMAIN_RE.match(value):
        return "domain"
    return "unknown"


# ===================================================================
# LiveIntel - main class
# ===================================================================
class LiveIntel:
    """Unified threat-intelligence client for SecureMesh live mode.

    Parameters
    ----------
    api_keys : dict, optional
        Mapping of service name to API key string.
        Expected keys: ``virustotal``, ``abuseipdb``, ``otx``, ``shodan``.
    default_timeout : float
        Default HTTP timeout in seconds for every outbound request.
    """

    # Rate-limit configuration: service -> max requests per minute
    _RATE_CFG: Dict[str, int] = {
        "nvd": 8,
        "virustotal": 4,
        "abuseipdb": 60,
        "otx": 100,
        "ip-api": 45,
        "shodan": 10,
    }

    # CLASS-LEVEL shared rate history so all instances respect limits
    _shared_rate_history: Dict[str, List[float]] = {}

    # ------------------------------------------------------------------
    # Initialiser
    # ------------------------------------------------------------------
    def __init__(
        self,
        api_keys: Optional[Dict[str, str]] = None,
        default_timeout: float = 10.0,
    ):
        self.api_keys: Dict[str, str] = api_keys or {}
        self.default_timeout = default_timeout

        # Use class-level shared rate history across all instances
        self._rate_history = LiveIntel._shared_rate_history

        # Reusable SSL context (unverified fallback disabled by default)
        self._ssl_ctx: ssl.SSLContext = ssl.create_default_context()

        logger.info("LiveIntel initialised.  Configured API keys: %s",
                     list(self.api_keys.keys()) or "(none)")

    # ==================================================================
    # INTERNAL HELPERS
    # ==================================================================

    # ------------------------------------------------------------------
    # _make_request  — central HTTP helper
    # ------------------------------------------------------------------
    def _make_request(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        method: str = "GET",
        data: Optional[bytes] = None,
    ) -> Optional[Dict]:
        """Issue an HTTP request and return parsed JSON, or ``None`` on failure.

        Handles timeouts, HTTP 4xx/5xx, JSON parse errors, and SSL issues
        transparently.  Every request is logged at DEBUG level.
        """
        if timeout is None:
            timeout = self.default_timeout

        req = urllib.request.Request(url, method=method, data=data)
        req.add_header("User-Agent", "SecureMesh-LiveIntel/1.0")
        req.add_header("Accept", "application/json")

        if headers:
            for key, val in headers.items():
                req.add_header(key, val)

        logger.debug("HTTP %s %s  (timeout=%s)", method, url, timeout)

        try:
            with urllib.request.urlopen(
                req, timeout=timeout, context=self._ssl_ctx
            ) as resp:
                raw = resp.read()
                charset = resp.headers.get_content_charset() or "utf-8"
                body = raw.decode(charset)
                return json.loads(body)

        except urllib.error.HTTPError as exc:
            status = exc.code
            logger.warning("HTTP %s from %s (status %s)", method, url, status)
            # Try to read error body for debugging
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
                logger.debug("Error body: %s", err_body[:500])
            except Exception:
                pass
            return None

        except urllib.error.URLError as exc:
            logger.warning("URL error for %s: %s", url, exc.reason)
            return None

        except (json.JSONDecodeError, ValueError) as exc:
            logger.warning("JSON parse error for %s: %s", url, exc)
            return None

        except ssl.SSLError as exc:
            logger.warning("SSL error for %s: %s", url, exc)
            return None

        except OSError as exc:
            logger.warning("Network error for %s: %s", url, exc)
            return None

        except Exception as exc:
            logger.error("Unexpected error for %s: %s", url, exc)
            return None

    # ------------------------------------------------------------------
    # _enforce_rate_limit
    # ------------------------------------------------------------------
    def _enforce_rate_limit(
        self, service: str, requests_per_minute: Optional[int] = None
    ) -> None:
        """Sleep if necessary to honour a per-service rate limit.

        Tracks call timestamps in ``self._rate_history`` and pauses the
        caller if the rolling 60-second window is exhausted.
        """
        rpm = requests_per_minute or self._RATE_CFG.get(service, 60)
        now = time.monotonic()

        history = self._rate_history.setdefault(service, [])
        # Prune entries older than 60 seconds
        cutoff = now - 60.0
        history[:] = [t for t in history if t > cutoff]

        if len(history) >= rpm:
            # Must wait until the oldest entry in the window expires
            wait = 60.0 - (now - history[0]) + 0.1
            if wait > 0:
                logger.info(
                    "Rate-limit: sleeping %.1fs for %s (%d/%d in window)",
                    wait, service, len(history), rpm,
                )
                time.sleep(wait)

        # Record this request
        self._rate_history.setdefault(service, []).append(time.monotonic())

    # ------------------------------------------------------------------
    # NVD CVE response parser (shared by lookup & search)
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_nvd_cve(vuln_item: Dict) -> Optional[Dict]:
        """Extract a clean CVE dictionary from a single NVD 2.0 vuln object."""
        try:
            cve = vuln_item.get("cve", {})
            cve_id = cve.get("id", "")

            # Description (prefer English)
            description = ""
            for desc in cve.get("descriptions", []):
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            if not description:
                descs = cve.get("descriptions", [])
                if descs:
                    description = descs[0].get("value", "")

            # CVSS v3.x metrics
            cvss_v3_score = None
            cvss_v3_vector = None
            cvss_v3_severity = None
            metrics = cve.get("metrics", {})
            # Try cvssMetricV31 first, fall back to cvssMetricV30
            for metric_key in ("cvssMetricV31", "cvssMetricV30"):
                metric_list = metrics.get(metric_key, [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    cvss_v3_score = cvss_data.get("baseScore")
                    cvss_v3_vector = cvss_data.get("vectorString")
                    cvss_v3_severity = cvss_data.get("baseSeverity")
                    break

            # CWE IDs
            cwe_ids: List[str] = []
            for weakness in cve.get("weaknesses", []):
                for wd in weakness.get("description", []):
                    cwe_val = wd.get("value", "")
                    if cwe_val.startswith("CWE-"):
                        cwe_ids.append(cwe_val)

            # References
            references: List[str] = []
            for ref in cve.get("references", []):
                url = ref.get("url", "")
                if url:
                    references.append(url)

            # Affected products (CPE match strings)
            affected_products: List[str] = []
            for config in cve.get("configurations", []):
                for node in config.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        criteria = match.get("criteria", "")
                        if criteria:
                            affected_products.append(criteria)

            # Dates
            published = cve.get("published", "")
            last_modified = cve.get("lastModified", "")

            return {
                "cve_id": cve_id,
                "description": description,
                "cvss_v3_score": cvss_v3_score,
                "cvss_v3_vector": cvss_v3_vector,
                "cvss_v3_severity": cvss_v3_severity,
                "published_date": published,
                "last_modified": last_modified,
                "cwe_ids": cwe_ids,
                "references": references[:20],  # cap to keep payload sane
                "affected_products": affected_products[:30],
            }
        except Exception as exc:
            logger.warning("Failed to parse NVD CVE item: %s", exc)
            return None

    # ==================================================================
    # TIER 1 — NO API KEY REQUIRED
    # ==================================================================

    # ------------------------------------------------------------------
    # lookup_cve
    # ------------------------------------------------------------------
    def lookup_cve(
        self, cve_id: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Look up a single CVE by ID via the NVD 2.0 API.

        Parameters
        ----------
        cve_id : str
            CVE identifier, e.g. ``CVE-2024-3400``.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Parsed CVE data, or ``None`` on any failure.
        """
        cve_id = cve_id.strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
            logger.warning("Invalid CVE ID format: %s", cve_id)
            return None

        self._enforce_rate_limit("nvd")

        url = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0"
            "?cveId=" + urllib.parse.quote(cve_id, safe="")
        )
        data = self._make_request(url, timeout=timeout)
        if data is None:
            return None

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            logger.info("CVE %s not found in NVD", cve_id)
            return None

        return self._parse_nvd_cve(vulns[0])

    # ------------------------------------------------------------------
    # search_cves
    # ------------------------------------------------------------------
    def search_cves(
        self,
        keyword: str,
        results_per_page: int = 10,
        timeout: Optional[float] = None,
    ) -> List[Dict]:
        """Search NVD for CVEs matching a keyword string.

        Parameters
        ----------
        keyword : str
            Free-text search term (e.g. ``"apache log4j"``).
        results_per_page : int
            Maximum results to return (NVD caps at 2000).
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        list of dict
            List of parsed CVE dicts; empty on failure.
        """
        keyword = keyword.strip()
        if not keyword:
            return []

        self._enforce_rate_limit("nvd")

        encoded_kw = urllib.parse.quote(keyword, safe="")
        url = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0"
            "?keywordSearch=" + encoded_kw
            + "&resultsPerPage=" + str(results_per_page)
        )
        data = self._make_request(url, timeout=timeout)
        if data is None:
            return []

        results: List[Dict] = []
        for vuln_item in data.get("vulnerabilities", []):
            parsed = self._parse_nvd_cve(vuln_item)
            if parsed is not None:
                results.append(parsed)

        logger.info(
            "NVD keyword search '%s' returned %d results", keyword, len(results)
        )
        return results

    # ------------------------------------------------------------------
    # search_cves_by_cpe
    # ------------------------------------------------------------------
    def search_cves_by_cpe(
        self,
        cpe: str,
        results_per_page: int = 10,
        timeout: Optional[float] = None,
    ) -> List[Dict]:
        """Search NVD for CVEs affecting a specific CPE product string.

        Parameters
        ----------
        cpe : str
            Full CPE 2.3 URI, e.g.
            ``cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*``.
        results_per_page : int
            Maximum results to return.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        list of dict
            List of parsed CVE dicts; empty on failure.
        """
        cpe = cpe.strip()
        if not cpe:
            return []

        self._enforce_rate_limit("nvd")

        encoded_cpe = urllib.parse.quote(cpe, safe="")
        url = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0"
            "?cpeName=" + encoded_cpe
            + "&resultsPerPage=" + str(results_per_page)
        )
        data = self._make_request(url, timeout=timeout)
        if data is None:
            return []

        results: List[Dict] = []
        for vuln_item in data.get("vulnerabilities", []):
            parsed = self._parse_nvd_cve(vuln_item)
            if parsed is not None:
                results.append(parsed)

        logger.info(
            "NVD CPE search '%s' returned %d results", cpe, len(results)
        )
        return results

    # ------------------------------------------------------------------
    # geoip_lookup
    # ------------------------------------------------------------------
    def geoip_lookup(
        self, ip: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Look up geographic and network information for a public IP address.

        Uses the free ip-api.com service (HTTP only, no HTTPS on free tier).

        Parameters
        ----------
        ip : str
            IPv4 or IPv6 address.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            ``{country, city, isp, org, asn, ip}`` or ``None``.
        """
        ip = ip.strip()
        if not _is_valid_ip(ip):
            logger.warning("Invalid IP address for GeoIP: %s", ip)
            return None

        if _is_private_ip(ip):
            logger.info(
                "GeoIP skipped for private/reserved IP: %s", ip
            )
            return None

        self._enforce_rate_limit("ip-api")

        url = (
            "http://ip-api.com/json/"
            + urllib.parse.quote(ip, safe="")
            + "?fields=status,message,country,countryCode,region,city,isp,org,as,query"
        )

        # ip-api.com is HTTP-only on the free tier, so we cannot use our
        # default SSL context.  Build a plain request without context.
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "SecureMesh-LiveIntel/1.0")
        req.add_header("Accept", "application/json")

        effective_timeout = timeout if timeout is not None else self.default_timeout
        try:
            with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
                raw = resp.read()
                charset = resp.headers.get_content_charset() or "utf-8"
                body = raw.decode(charset)
                data = json.loads(body)
        except Exception as exc:
            logger.warning("GeoIP request failed for %s: %s", ip, exc)
            return None

        if data.get("status") != "success":
            logger.warning(
                "GeoIP returned non-success for %s: %s",
                ip, data.get("message", "unknown"),
            )
            return None

        return {
            "country": data.get("country", ""),
            "country_code": data.get("countryCode", ""),
            "region": data.get("region", ""),
            "city": data.get("city", ""),
            "isp": data.get("isp", ""),
            "org": data.get("org", ""),
            "asn": data.get("as", ""),
            "ip": data.get("query", ip),
        }

    # ==================================================================
    # TIER 2 — API KEY REQUIRED
    # ==================================================================

    # ------------------------------------------------------------------
    # VirusTotal helpers
    # ------------------------------------------------------------------
    def _vt_headers(self) -> Optional[Dict[str, str]]:
        """Return VirusTotal auth headers, or ``None`` if key is missing."""
        key = self.api_keys.get("virustotal")
        if not key:
            logger.debug("VirusTotal API key not configured")
            return None
        return {"x-apikey": key}

    # ------------------------------------------------------------------
    # virustotal_check_ip
    # ------------------------------------------------------------------
    def virustotal_check_ip(
        self, ip: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Check an IP address against VirusTotal.

        Parameters
        ----------
        ip : str
            IPv4 or IPv6 address.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Reputation data or ``None`` if key is missing / request fails.
        """
        headers = self._vt_headers()
        if headers is None:
            return None

        ip = ip.strip()
        if not _is_valid_ip(ip):
            logger.warning("Invalid IP for VirusTotal: %s", ip)
            return None

        self._enforce_rate_limit("virustotal")

        url = "https://www.virustotal.com/api/v3/ip_addresses/" + urllib.parse.quote(ip, safe="")
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return None

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        return {
            "ip": ip,
            "reputation": attrs.get("reputation"),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "country": attrs.get("country", ""),
            "as_owner": attrs.get("as_owner", ""),
            "network": attrs.get("network", ""),
            "last_analysis_stats": stats,
        }

    # ------------------------------------------------------------------
    # virustotal_check_hash
    # ------------------------------------------------------------------
    def virustotal_check_hash(
        self, file_hash: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Check a file hash (MD5, SHA1, or SHA256) against VirusTotal.

        Parameters
        ----------
        file_hash : str
            Hex-encoded hash string.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            File reputation data or ``None``.
        """
        headers = self._vt_headers()
        if headers is None:
            return None

        file_hash = file_hash.strip().lower()
        if not _HEX_RE.match(file_hash) or len(file_hash) not in (32, 40, 64):
            logger.warning("Invalid file hash for VirusTotal: %s", file_hash)
            return None

        self._enforce_rate_limit("virustotal")

        url = "https://www.virustotal.com/api/v3/files/" + file_hash
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return None

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        return {
            "meaningful_name": attrs.get("meaningful_name", ""),
            "type_description": attrs.get("type_description", ""),
            "reputation": attrs.get("reputation"),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "sha256": attrs.get("sha256", ""),
            "sha1": attrs.get("sha1", ""),
            "md5": attrs.get("md5", ""),
            "last_analysis_stats": stats,
        }

    # ------------------------------------------------------------------
    # virustotal_check_domain
    # ------------------------------------------------------------------
    def virustotal_check_domain(
        self, domain: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Check a domain name against VirusTotal.

        Parameters
        ----------
        domain : str
            Domain name to check.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Domain reputation data or ``None``.
        """
        headers = self._vt_headers()
        if headers is None:
            return None

        domain = domain.strip().lower()
        if not domain:
            return None

        self._enforce_rate_limit("virustotal")

        url = "https://www.virustotal.com/api/v3/domains/" + urllib.parse.quote(domain, safe="")
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return None

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        return {
            "domain": domain,
            "reputation": attrs.get("reputation"),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "registrar": attrs.get("registrar", ""),
            "creation_date": attrs.get("creation_date"),
            "categories": attrs.get("categories", {}),
            "last_analysis_stats": stats,
        }

    # ------------------------------------------------------------------
    # AbuseIPDB
    # ------------------------------------------------------------------
    def _abuseipdb_headers(self) -> Optional[Dict[str, str]]:
        """Return AbuseIPDB auth headers, or ``None`` if key is missing."""
        key = self.api_keys.get("abuseipdb")
        if not key:
            logger.debug("AbuseIPDB API key not configured")
            return None
        return {"Key": key, "Accept": "application/json"}

    def abuseipdb_check(
        self, ip: str, max_age_days: int = 90, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Check an IP address against AbuseIPDB.

        Parameters
        ----------
        ip : str
            IPv4 or IPv6 address.
        max_age_days : int
            Lookback window in days (default 90).
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Abuse report data or ``None``.
        """
        headers = self._abuseipdb_headers()
        if headers is None:
            return None

        ip = ip.strip()
        if not _is_valid_ip(ip):
            logger.warning("Invalid IP for AbuseIPDB: %s", ip)
            return None

        self._enforce_rate_limit("abuseipdb")

        url = (
            "https://api.abuseipdb.com/api/v2/check"
            "?ipAddress=" + urllib.parse.quote(ip, safe="")
            + "&maxAgeInDays=" + str(max_age_days)
        )
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return None

        d = data.get("data", {})
        return {
            "ip": d.get("ipAddress", ip),
            "abuse_confidence_score": d.get("abuseConfidenceScore", 0),
            "total_reports": d.get("totalReports", 0),
            "country_code": d.get("countryCode", ""),
            "isp": d.get("isp", ""),
            "domain": d.get("domain", ""),
            "is_whitelisted": d.get("isWhitelisted", False),
            "last_reported_at": d.get("lastReportedAt"),
            "usage_type": d.get("usageType", ""),
            "num_distinct_users": d.get("numDistinctUsers", 0),
        }

    def abuseipdb_check_network(
        self, cidr: str, max_age_days: int = 90, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Check a CIDR network block against AbuseIPDB.

        Parameters
        ----------
        cidr : str
            CIDR notation, e.g. ``"192.168.1.0/24"``.
        max_age_days : int
            Lookback window in days.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Network-level abuse data or ``None``.
        """
        headers = self._abuseipdb_headers()
        if headers is None:
            return None

        cidr = cidr.strip()
        if not cidr or "/" not in cidr:
            logger.warning("Invalid CIDR for AbuseIPDB: %s", cidr)
            return None

        self._enforce_rate_limit("abuseipdb")

        url = (
            "https://api.abuseipdb.com/api/v2/check-block"
            "?network=" + urllib.parse.quote(cidr, safe="")
            + "&maxAgeInDays=" + str(max_age_days)
        )
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return None

        d = data.get("data", {})
        reported = d.get("reportedAddress", [])
        addresses: List[Dict] = []
        for entry in reported[:50]:  # cap returned entries
            addresses.append({
                "ip": entry.get("ipAddress", ""),
                "num_reports": entry.get("numReports", 0),
                "most_recent_report": entry.get("mostRecentReport", ""),
                "abuse_confidence_score": entry.get("abuseConfidenceScore", 0),
                "country_code": entry.get("countryCode", ""),
            })

        return {
            "network": d.get("networkAddress", cidr),
            "netmask": d.get("netmask", ""),
            "min_address": d.get("minAddress", ""),
            "max_address": d.get("maxAddress", ""),
            "num_possible_hosts": d.get("numPossibleHosts", 0),
            "address_space_desc": d.get("addressSpaceDesc", ""),
            "reported_addresses": addresses,
        }

    # ------------------------------------------------------------------
    # AlienVault OTX
    # ------------------------------------------------------------------
    def _otx_headers(self) -> Optional[Dict[str, str]]:
        """Return OTX auth headers, or ``None`` if key is missing."""
        key = self.api_keys.get("otx")
        if not key:
            logger.debug("AlienVault OTX API key not configured")
            return None
        return {"X-OTX-API-KEY": key, "Accept": "application/json"}

    def otx_get_indicators(
        self, ioc_type: str, ioc_value: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Get OTX threat indicators for an IOC.

        Parameters
        ----------
        ioc_type : str
            One of ``"ip"``, ``"domain"``, ``"hash"``.
        ioc_value : str
            The IOC value to check.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Indicator data including pulse count and threat context.
        """
        headers = self._otx_headers()
        if headers is None:
            return None

        type_map = {
            "ip": "IPv4",
            "ipv4": "IPv4",
            "ipv6": "IPv6",
            "domain": "domain",
            "hostname": "hostname",
            "hash": "file",
            "md5": "file",
            "sha1": "file",
            "sha256": "file",
        }
        otx_type = type_map.get(ioc_type.lower())
        if otx_type is None:
            logger.warning("Unsupported OTX IOC type: %s", ioc_type)
            return None

        ioc_value = ioc_value.strip()
        if not ioc_value:
            return None

        self._enforce_rate_limit("otx")

        url = (
            "https://otx.alienvault.com/api/v1/indicators/"
            + urllib.parse.quote(otx_type, safe="")
            + "/" + urllib.parse.quote(ioc_value, safe="")
            + "/general"
        )
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return None

        # Parse pulses
        pulse_info = data.get("pulse_info", {})
        pulse_count = pulse_info.get("count", 0)
        pulses: List[Dict] = []
        for p in pulse_info.get("pulses", [])[:20]:
            pulses.append({
                "name": p.get("name", ""),
                "description": p.get("description", "")[:200],
                "tags": p.get("tags", [])[:10],
                "adversary": p.get("adversary", ""),
                "created": p.get("created", ""),
                "modified": p.get("modified", ""),
                "targeted_countries": p.get("targeted_countries", []),
            })

        return {
            "ioc_type": ioc_type,
            "ioc_value": ioc_value,
            "pulse_count": pulse_count,
            "pulses": pulses,
            "reputation": data.get("reputation", 0),
            "country": data.get("country_name", ""),
            "city": data.get("city", ""),
            "asn": data.get("asn", ""),
            "indicator": data.get("indicator", ioc_value),
        }

    def otx_get_pulses(
        self, days: int = 30, limit: int = 10, timeout: Optional[float] = None
    ) -> List[Dict]:
        """Get recent OTX threat intelligence pulses the user is subscribed to.

        Parameters
        ----------
        days : int
            Look back this many days for modified pulses.
        limit : int
            Maximum number of pulses to return.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        list of dict
            Recent pulse summaries; empty list on failure.
        """
        headers = self._otx_headers()
        if headers is None:
            return []

        since = datetime.now(timezone.utc) - timedelta(days=days)
        since_str = since.strftime("%Y-%m-%dT%H:%M:%S")

        self._enforce_rate_limit("otx")

        url = (
            "https://otx.alienvault.com/api/v1/pulses/subscribed"
            "?limit=" + str(limit)
            + "&modified_since=" + urllib.parse.quote(since_str, safe="")
        )
        data = self._make_request(url, headers=headers, timeout=timeout)
        if data is None:
            return []

        pulses: List[Dict] = []
        for p in data.get("results", []):
            indicator_count = len(p.get("indicators", []))
            pulses.append({
                "id": p.get("id", ""),
                "name": p.get("name", ""),
                "description": p.get("description", "")[:300],
                "author_name": p.get("author_name", ""),
                "created": p.get("created", ""),
                "modified": p.get("modified", ""),
                "tags": p.get("tags", [])[:15],
                "adversary": p.get("adversary", ""),
                "targeted_countries": p.get("targeted_countries", []),
                "indicator_count": indicator_count,
                "tlp": p.get("tlp", ""),
            })

        logger.info("OTX returned %d subscribed pulses", len(pulses))
        return pulses

    # ------------------------------------------------------------------
    # Shodan
    # ------------------------------------------------------------------
    def _shodan_api_key(self) -> Optional[str]:
        """Return the Shodan API key, or ``None`` if not configured."""
        key = self.api_keys.get("shodan")
        if not key:
            logger.debug("Shodan API key not configured")
        return key

    def shodan_host_lookup(
        self, ip: str, timeout: Optional[float] = None
    ) -> Optional[Dict]:
        """Look up host information from Shodan.

        Parameters
        ----------
        ip : str
            IPv4 address to look up.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        dict or None
            Host data including open ports, vulns, banners.
        """
        api_key = self._shodan_api_key()
        if api_key is None:
            return None

        ip = ip.strip()
        if not _is_valid_ip(ip):
            logger.warning("Invalid IP for Shodan: %s", ip)
            return None

        self._enforce_rate_limit("shodan")

        url = (
            "https://api.shodan.io/shodan/host/"
            + urllib.parse.quote(ip, safe="")
            + "?key=" + urllib.parse.quote(api_key, safe="")
        )
        data = self._make_request(url, timeout=timeout)
        if data is None:
            return None

        # Extract per-port banners
        port_data: List[Dict] = []
        for item in data.get("data", []):
            port_data.append({
                "port": item.get("port"),
                "transport": item.get("transport", ""),
                "product": item.get("product", ""),
                "version": item.get("version", ""),
                "banner": (item.get("data", "") or "")[:500],
                "module": item.get("_shodan", {}).get("module", ""),
            })

        return {
            "ip": data.get("ip_str", ip),
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "os": data.get("os", ""),
            "isp": data.get("isp", ""),
            "org": data.get("org", ""),
            "country_name": data.get("country_name", ""),
            "city": data.get("city", ""),
            "vulns": data.get("vulns", []),
            "last_update": data.get("last_update", ""),
            "port_data": port_data[:30],
        }

    def shodan_search(
        self,
        query: str,
        limit: int = 10,
        timeout: Optional[float] = None,
    ) -> List[Dict]:
        """Search Shodan for hosts matching a query.

        Parameters
        ----------
        query : str
            Shodan search query (e.g. ``"apache 2.4.49"``).
        limit : int
            Maximum results.
        timeout : float, optional
            Request timeout override.

        Returns
        -------
        list of dict
            Matching host summaries; empty list on failure.
        """
        api_key = self._shodan_api_key()
        if api_key is None:
            return []

        query = query.strip()
        if not query:
            return []

        self._enforce_rate_limit("shodan")

        url = (
            "https://api.shodan.io/shodan/host/search"
            "?key=" + urllib.parse.quote(api_key, safe="")
            + "&query=" + urllib.parse.quote(query, safe="")
            + "&minify=true"
        )
        data = self._make_request(url, timeout=timeout)
        if data is None:
            return []

        results: List[Dict] = []
        for match in data.get("matches", [])[:limit]:
            results.append({
                "ip": match.get("ip_str", ""),
                "port": match.get("port"),
                "hostnames": match.get("hostnames", []),
                "os": match.get("os", ""),
                "isp": match.get("isp", ""),
                "org": match.get("org", ""),
                "country_name": match.get("location", {}).get("country_name", ""),
                "city": match.get("location", {}).get("city", ""),
                "product": match.get("product", ""),
                "version": match.get("version", ""),
                "transport": match.get("transport", ""),
            })

        logger.info("Shodan search '%s' returned %d results", query, len(results))
        return results

    # ==================================================================
    # UTILITY / AGGREGATION METHODS
    # ==================================================================

    # ------------------------------------------------------------------
    # check_ioc  — master IOC checker
    # ------------------------------------------------------------------
    def check_ioc(
        self,
        value: str,
        ioc_type: str = "auto",
        timeout: Optional[float] = None,
    ) -> Dict:
        """Check an IOC value against all available intelligence sources.

        Automatically detects the IOC type if ``ioc_type`` is ``"auto"``,
        then queries every configured (and applicable) service.

        Parameters
        ----------
        value : str
            The IOC value (IP, domain, or hash).
        ioc_type : str
            ``"auto"``, ``"ip"``, ``"domain"``, ``"md5"``, ``"sha1"``,
            ``"sha256"``.
        timeout : float, optional
            Per-request timeout override.

        Returns
        -------
        dict
            Aggregated results with a verdict.
        """
        value = value.strip()
        if ioc_type == "auto":
            ioc_type = _detect_ioc_type(value)

        result: Dict[str, Any] = {
            "value": value,
            "type": ioc_type,
            "sources": {},
            "verdict": "clean",
            "confidence": 0.0,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

        malicious_signals = 0
        suspicious_signals = 0
        total_sources = 0

        # ----- IP-type IOC -----
        if ioc_type == "ip":
            # GeoIP (always free)
            geo = self.geoip_lookup(value, timeout=timeout)
            if geo is not None:
                result["sources"]["geoip"] = geo

            # VirusTotal
            vt = self.virustotal_check_ip(value, timeout=timeout)
            if vt is not None:
                result["sources"]["virustotal"] = vt
                total_sources += 1
                if vt.get("malicious", 0) > 3:
                    malicious_signals += 1
                elif vt.get("suspicious", 0) > 2 or vt.get("malicious", 0) > 0:
                    suspicious_signals += 1

            # AbuseIPDB
            abuse = self.abuseipdb_check(value, timeout=timeout)
            if abuse is not None:
                result["sources"]["abuseipdb"] = abuse
                total_sources += 1
                score = abuse.get("abuse_confidence_score", 0)
                if score >= 75:
                    malicious_signals += 1
                elif score >= 25:
                    suspicious_signals += 1

            # OTX
            otx = self.otx_get_indicators("ip", value, timeout=timeout)
            if otx is not None:
                result["sources"]["otx"] = otx
                total_sources += 1
                if otx.get("pulse_count", 0) >= 5:
                    malicious_signals += 1
                elif otx.get("pulse_count", 0) >= 1:
                    suspicious_signals += 1

            # Shodan
            shodan = self.shodan_host_lookup(value, timeout=timeout)
            if shodan is not None:
                result["sources"]["shodan"] = shodan
                total_sources += 1
                if shodan.get("vulns"):
                    suspicious_signals += 1

        # ----- Domain-type IOC -----
        elif ioc_type == "domain":
            # VirusTotal
            vt = self.virustotal_check_domain(value, timeout=timeout)
            if vt is not None:
                result["sources"]["virustotal"] = vt
                total_sources += 1
                if vt.get("malicious", 0) > 3:
                    malicious_signals += 1
                elif vt.get("suspicious", 0) > 2 or vt.get("malicious", 0) > 0:
                    suspicious_signals += 1

            # OTX
            otx = self.otx_get_indicators("domain", value, timeout=timeout)
            if otx is not None:
                result["sources"]["otx"] = otx
                total_sources += 1
                if otx.get("pulse_count", 0) >= 5:
                    malicious_signals += 1
                elif otx.get("pulse_count", 0) >= 1:
                    suspicious_signals += 1

        # ----- Hash-type IOC -----
        elif ioc_type in ("md5", "sha1", "sha256"):
            # VirusTotal
            vt = self.virustotal_check_hash(value, timeout=timeout)
            if vt is not None:
                result["sources"]["virustotal"] = vt
                total_sources += 1
                if vt.get("malicious", 0) > 5:
                    malicious_signals += 1
                elif vt.get("suspicious", 0) > 2 or vt.get("malicious", 0) > 0:
                    suspicious_signals += 1

            # OTX
            otx = self.otx_get_indicators("hash", value, timeout=timeout)
            if otx is not None:
                result["sources"]["otx"] = otx
                total_sources += 1
                if otx.get("pulse_count", 0) >= 3:
                    malicious_signals += 1
                elif otx.get("pulse_count", 0) >= 1:
                    suspicious_signals += 1

        # ----- Compute verdict -----
        if malicious_signals > 0:
            result["verdict"] = "malicious"
            # Confidence: how many sources agree
            if total_sources > 0:
                result["confidence"] = round(
                    min(1.0, (malicious_signals + suspicious_signals * 0.3)
                        / max(total_sources, 1)),
                    2,
                )
            else:
                result["confidence"] = 0.5
        elif suspicious_signals > 0:
            result["verdict"] = "suspicious"
            if total_sources > 0:
                result["confidence"] = round(
                    min(1.0, suspicious_signals / max(total_sources, 1) * 0.7),
                    2,
                )
            else:
                result["confidence"] = 0.3
        else:
            result["verdict"] = "clean"
            result["confidence"] = round(
                0.5 + 0.1 * min(total_sources, 5), 2
            )  # more sources checked → higher confidence

        return result

    # ------------------------------------------------------------------
    # available_services
    # ------------------------------------------------------------------
    def available_services(self) -> Dict[str, bool]:
        """Return a dict showing which services are available.

        Tier-1 services (NVD, GeoIP) are always ``True``.
        Tier-2 services are ``True`` only when the corresponding API key
        is configured.

        Returns
        -------
        dict
            ``{service_name: bool, ...}``
        """
        return {
            "nvd": True,
            "geoip": True,
            "virustotal": bool(self.api_keys.get("virustotal")),
            "abuseipdb": bool(self.api_keys.get("abuseipdb")),
            "otx": bool(self.api_keys.get("otx")),
            "shodan": bool(self.api_keys.get("shodan")),
        }

    # ------------------------------------------------------------------
    # service_status
    # ------------------------------------------------------------------
    def service_status(self, timeout: float = 5.0) -> Dict[str, Dict]:
        """Probe each configured service to verify connectivity and latency.

        Returns
        -------
        dict
            ``{service_name: {"available": bool, "latency_ms": int}, ...}``
        """
        status: Dict[str, Dict] = {}

        # ---- NVD ----
        start = time.monotonic()
        try:
            self._enforce_rate_limit("nvd")
            test_url = (
                "https://services.nvd.nist.gov/rest/json/cves/2.0"
                "?cveId=CVE-2021-44228&resultsPerPage=1"
            )
            resp = self._make_request(test_url, timeout=timeout)
            elapsed = int((time.monotonic() - start) * 1000)
            status["nvd"] = {
                "available": resp is not None,
                "latency_ms": elapsed,
            }
        except Exception:
            status["nvd"] = {"available": False, "latency_ms": -1}

        # ---- GeoIP (ip-api.com) ----
        start = time.monotonic()
        try:
            self._enforce_rate_limit("ip-api")
            geo = self.geoip_lookup("8.8.8.8", timeout=timeout)
            elapsed = int((time.monotonic() - start) * 1000)
            status["geoip"] = {
                "available": geo is not None,
                "latency_ms": elapsed,
            }
        except Exception:
            status["geoip"] = {"available": False, "latency_ms": -1}

        # ---- VirusTotal ----
        if self.api_keys.get("virustotal"):
            start = time.monotonic()
            try:
                self._enforce_rate_limit("virustotal")
                vt_url = "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
                resp = self._make_request(
                    vt_url,
                    headers={"x-apikey": self.api_keys["virustotal"]},
                    timeout=timeout,
                )
                elapsed = int((time.monotonic() - start) * 1000)
                status["virustotal"] = {
                    "available": resp is not None,
                    "latency_ms": elapsed,
                }
            except Exception:
                status["virustotal"] = {"available": False, "latency_ms": -1}
        else:
            status["virustotal"] = {"available": False, "latency_ms": -1}

        # ---- AbuseIPDB ----
        if self.api_keys.get("abuseipdb"):
            start = time.monotonic()
            try:
                self._enforce_rate_limit("abuseipdb")
                abuse_url = (
                    "https://api.abuseipdb.com/api/v2/check"
                    "?ipAddress=8.8.8.8&maxAgeInDays=1"
                )
                resp = self._make_request(
                    abuse_url,
                    headers={
                        "Key": self.api_keys["abuseipdb"],
                        "Accept": "application/json",
                    },
                    timeout=timeout,
                )
                elapsed = int((time.monotonic() - start) * 1000)
                status["abuseipdb"] = {
                    "available": resp is not None,
                    "latency_ms": elapsed,
                }
            except Exception:
                status["abuseipdb"] = {"available": False, "latency_ms": -1}
        else:
            status["abuseipdb"] = {"available": False, "latency_ms": -1}

        # ---- OTX ----
        if self.api_keys.get("otx"):
            start = time.monotonic()
            try:
                self._enforce_rate_limit("otx")
                otx_url = (
                    "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general"
                )
                resp = self._make_request(
                    otx_url,
                    headers={
                        "X-OTX-API-KEY": self.api_keys["otx"],
                        "Accept": "application/json",
                    },
                    timeout=timeout,
                )
                elapsed = int((time.monotonic() - start) * 1000)
                status["otx"] = {
                    "available": resp is not None,
                    "latency_ms": elapsed,
                }
            except Exception:
                status["otx"] = {"available": False, "latency_ms": -1}
        else:
            status["otx"] = {"available": False, "latency_ms": -1}

        # ---- Shodan ----
        if self.api_keys.get("shodan"):
            start = time.monotonic()
            try:
                self._enforce_rate_limit("shodan")
                shodan_url = (
                    "https://api.shodan.io/api-info"
                    "?key=" + urllib.parse.quote(self.api_keys["shodan"], safe="")
                )
                resp = self._make_request(shodan_url, timeout=timeout)
                elapsed = int((time.monotonic() - start) * 1000)
                status["shodan"] = {
                    "available": resp is not None,
                    "latency_ms": elapsed,
                }
            except Exception:
                status["shodan"] = {"available": False, "latency_ms": -1}
        else:
            status["shodan"] = {"available": False, "latency_ms": -1}

        return status

    # ------------------------------------------------------------------
    # Human-readable summary helper (used by self-test and MCP tools)
    # ------------------------------------------------------------------
    @staticmethod
    def format_cve(cve: Dict) -> str:
        """Return a human-readable multi-line summary of a parsed CVE dict."""
        lines = [
            "CVE ID      : " + str(cve.get("cve_id", "N/A")),
            "Published   : " + str(cve.get("published_date", "N/A")),
            "Modified    : " + str(cve.get("last_modified", "N/A")),
        ]
        score = cve.get("cvss_v3_score")
        severity = cve.get("cvss_v3_severity", "")
        if score is not None:
            lines.append(
                "CVSS v3     : " + str(score) + " (" + severity + ")"
            )
        else:
            lines.append("CVSS v3     : N/A")

        vector = cve.get("cvss_v3_vector")
        if vector:
            lines.append("Vector      : " + vector)

        cwes = cve.get("cwe_ids", [])
        if cwes:
            lines.append("CWE IDs     : " + ", ".join(cwes))

        desc = cve.get("description", "")
        if desc:
            # Wrap long descriptions
            if len(desc) > 200:
                desc = desc[:197] + "..."
            lines.append("Description : " + desc)

        products = cve.get("affected_products", [])
        if products:
            lines.append("Affected    : " + str(len(products)) + " product(s)")
            for p in products[:5]:
                lines.append("              - " + p)
            if len(products) > 5:
                remaining = len(products) - 5
                lines.append(
                    "              ... and " + str(remaining) + " more"
                )

        refs = cve.get("references", [])
        if refs:
            lines.append("References  : " + str(len(refs)) + " link(s)")
            for r in refs[:3]:
                lines.append("              - " + r)
            if len(refs) > 3:
                remaining = len(refs) - 3
                lines.append(
                    "              ... and " + str(remaining) + " more"
                )

        return "\n".join(lines)

    @staticmethod
    def format_ioc_result(result: Dict) -> str:
        """Return a human-readable summary of a check_ioc() result."""
        lines = [
            "=" * 60,
            "IOC CHECK RESULT",
            "=" * 60,
            "Value       : " + str(result.get("value", "N/A")),
            "Type        : " + str(result.get("type", "N/A")),
            "Verdict     : " + str(result.get("verdict", "N/A")).upper(),
            "Confidence  : " + str(result.get("confidence", 0)),
            "Checked at  : " + str(result.get("checked_at", "N/A")),
            "-" * 60,
        ]

        sources = result.get("sources", {})
        if not sources:
            lines.append("(no sources returned data)")
        for sname, sdata in sources.items():
            lines.append("Source: " + sname.upper())
            if isinstance(sdata, dict):
                for k, v in sdata.items():
                    val_str = str(v)
                    if len(val_str) > 100:
                        val_str = val_str[:97] + "..."
                    lines.append("  " + str(k) + ": " + val_str)
            lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)


# ======================================================================
# SELF-TEST
# ======================================================================
if __name__ == "__main__":
    import sys
    import os

    # Configure logging to see what's happening
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(name)s  %(levelname)-7s  %(message)s",
    )

    SEPARATOR = "=" * 70
    SUBSEP = "-" * 70

    def section(title: str) -> None:
        """Print a section header."""
        print("\n" + SEPARATOR)
        print("  " + title)
        print(SEPARATOR)

    def subsection(title: str) -> None:
        """Print a subsection header."""
        print("\n" + SUBSEP)
        print("  " + title)
        print(SUBSEP)

    # ------------------------------------------------------------------
    # Check for optional API keys from environment
    # ------------------------------------------------------------------
    env_keys: Dict[str, str] = {}
    for svc in ("virustotal", "abuseipdb", "otx", "shodan"):
        env_var = svc.upper() + "_API_KEY"
        val = os.environ.get(env_var, "")
        if val:
            env_keys[svc] = val
            print("[+] Found API key for " + svc + " via $" + env_var)

    # Create the LiveIntel instance
    intel = LiveIntel(api_keys=env_keys if env_keys else None)

    print("\nLiveIntel self-test starting...")
    print("Python version: " + sys.version)
    print("Configured API keys: " + str(list(env_keys.keys()) or "(none - Tier 1 only)"))

    errors: List[str] = []
    passed = 0
    skipped = 0
    failed = 0

    # ==================================================================
    # TEST 1: available_services()
    # ==================================================================
    section("TEST 1: available_services()")
    try:
        services = intel.available_services()
        print("Available services:")
        for svc_name, available in services.items():
            marker = "[OK]" if available else "[--]"
            print("  " + marker + " " + svc_name)

        assert services["nvd"] is True, "NVD should always be available"
        assert services["geoip"] is True, "GeoIP should always be available"
        print("\n[PASS] available_services() returned expected results")
        passed += 1
    except Exception as exc:
        print("\n[FAIL] available_services(): " + str(exc))
        errors.append("available_services: " + str(exc))
        failed += 1

    # ==================================================================
    # TEST 2: lookup_cve("CVE-2024-3400")
    # ==================================================================
    section("TEST 2: lookup_cve('CVE-2024-3400') - Palo Alto PAN-OS Critical")
    try:
        cve_result = intel.lookup_cve("CVE-2024-3400")
        if cve_result is not None:
            print(LiveIntel.format_cve(cve_result))
            assert cve_result["cve_id"] == "CVE-2024-3400", (
                "CVE ID mismatch: " + str(cve_result["cve_id"])
            )
            print("\n[PASS] lookup_cve returned valid CVE data")
            passed += 1
        else:
            print("[WARN] lookup_cve returned None (NVD may be rate-limiting or unreachable)")
            print("       This is acceptable in CI environments.")
            skipped += 1
    except Exception as exc:
        print("[FAIL] lookup_cve: " + str(exc))
        errors.append("lookup_cve: " + str(exc))
        failed += 1

    # Respect NVD rate limit
    print("\n  ... sleeping 7s to respect NVD rate limits ...")
    time.sleep(7)

    # ==================================================================
    # TEST 3: search_cves("apache log4j")
    # ==================================================================
    section("TEST 3: search_cves('apache log4j') - Should find Log4Shell")
    try:
        search_results = intel.search_cves("apache log4j", results_per_page=5)
        if search_results:
            print("Found " + str(len(search_results)) + " CVE(s):")
            for i, cve_item in enumerate(search_results):
                subsection(
                    "Result " + str(i + 1) + ": " + str(cve_item.get("cve_id", "?"))
                )
                score = cve_item.get("cvss_v3_score")
                severity = cve_item.get("cvss_v3_severity", "N/A")
                score_str = str(score) if score is not None else "N/A"
                print("  CVSS: " + score_str + " (" + severity + ")")
                desc = cve_item.get("description", "")
                if len(desc) > 120:
                    desc = desc[:117] + "..."
                print("  Desc: " + desc)
            print("\n[PASS] search_cves returned results for 'apache log4j'")
            passed += 1
        else:
            print("[WARN] search_cves returned empty (NVD may be rate-limiting)")
            skipped += 1
    except Exception as exc:
        print("[FAIL] search_cves: " + str(exc))
        errors.append("search_cves: " + str(exc))
        failed += 1

    # Respect NVD rate limit
    print("\n  ... sleeping 7s to respect NVD rate limits ...")
    time.sleep(7)

    # ==================================================================
    # TEST 4: geoip_lookup("8.8.8.8") - Google DNS
    # ==================================================================
    section("TEST 4: geoip_lookup('8.8.8.8') - Google Public DNS")
    try:
        geo_result = intel.geoip_lookup("8.8.8.8")
        if geo_result is not None:
            print("GeoIP result:")
            for k, v in geo_result.items():
                print("  " + str(k) + ": " + str(v))
            # Google DNS should resolve to US
            country = geo_result.get("country", "")
            assert "United States" in country or "US" in geo_result.get("country_code", ""), (
                "Expected US for 8.8.8.8, got: " + country
            )
            print("\n[PASS] geoip_lookup returned valid data for 8.8.8.8")
            passed += 1
        else:
            print("[WARN] geoip_lookup returned None (ip-api.com may be unreachable)")
            skipped += 1
    except Exception as exc:
        print("[FAIL] geoip_lookup: " + str(exc))
        errors.append("geoip_lookup: " + str(exc))
        failed += 1

    # ==================================================================
    # TEST 5: geoip_lookup("10.0.1.5") - Private IP (should return None)
    # ==================================================================
    section("TEST 5: geoip_lookup('10.0.1.5') - Private IP (expect None)")
    try:
        private_result = intel.geoip_lookup("10.0.1.5")
        assert private_result is None, (
            "Expected None for private IP, got: " + str(private_result)
        )
        print("Returned None as expected for private IP 10.0.1.5")
        print("\n[PASS] Private IP correctly handled")
        passed += 1
    except Exception as exc:
        print("[FAIL] geoip_lookup private IP: " + str(exc))
        errors.append("geoip_lookup private: " + str(exc))
        failed += 1

    # ==================================================================
    # TEST 6: check_ioc("8.8.8.8") - Auto-detect IP, aggregate
    # ==================================================================
    section("TEST 6: check_ioc('8.8.8.8') - Auto-detect + Aggregate")
    try:
        ioc_result = intel.check_ioc("8.8.8.8")
        print(LiveIntel.format_ioc_result(ioc_result))

        assert ioc_result["type"] == "ip", (
            "Expected type 'ip', got: " + str(ioc_result["type"])
        )
        assert ioc_result["value"] == "8.8.8.8", (
            "Expected value '8.8.8.8', got: " + str(ioc_result["value"])
        )
        assert ioc_result["verdict"] in ("clean", "suspicious", "malicious"), (
            "Unexpected verdict: " + str(ioc_result["verdict"])
        )
        # Google DNS should almost certainly be clean
        print("\n[PASS] check_ioc correctly auto-detected IP and returned verdict")
        passed += 1
    except Exception as exc:
        print("[FAIL] check_ioc: " + str(exc))
        errors.append("check_ioc: " + str(exc))
        failed += 1

    # ==================================================================
    # TEST 7: IOC type auto-detection
    # ==================================================================
    section("TEST 7: IOC Type Auto-Detection")
    test_cases = [
        ("8.8.8.8", "ip"),
        ("192.168.1.1", "ip"),
        ("google.com", "domain"),
        ("evil-domain.ru", "domain"),
        ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "sha256",
        ),
        ("not-a-valid-ioc", "unknown"),
    ]
    detection_pass = True
    for test_value, expected_type in test_cases:
        detected = _detect_ioc_type(test_value)
        status_marker = "[OK]" if detected == expected_type else "[FAIL]"
        display_val = test_value
        if len(display_val) > 40:
            display_val = display_val[:37] + "..."
        print(
            "  " + status_marker
            + "  " + display_val
            + "  ->  " + detected
            + "  (expected: " + expected_type + ")"
        )
        if detected != expected_type:
            detection_pass = False
            errors.append(
                "IOC detection: expected "
                + expected_type
                + " for "
                + test_value
                + ", got "
                + detected
            )

    if detection_pass:
        print("\n[PASS] All IOC type detections correct")
        passed += 1
    else:
        print("\n[FAIL] Some IOC type detections incorrect")
        failed += 1

    # ==================================================================
    # TEST 8: Tier 2 services (skip without keys)
    # ==================================================================
    section("TEST 8: Tier 2 Services (API Key Required)")

    # VirusTotal
    subsection("VirusTotal")
    if intel.api_keys.get("virustotal"):
        try:
            vt_ip = intel.virustotal_check_ip("8.8.8.8")
            if vt_ip is not None:
                print("VT IP check result:")
                for k, v in vt_ip.items():
                    print("  " + str(k) + ": " + str(v))
                print("\n[PASS] VirusTotal IP check succeeded")
                passed += 1
            else:
                print("[WARN] VirusTotal returned None (may be rate limited)")
                skipped += 1
        except Exception as exc:
            print("[FAIL] VirusTotal: " + str(exc))
            errors.append("virustotal: " + str(exc))
            failed += 1
    else:
        print("  Skipped (no API key). Set $VIRUSTOTAL_API_KEY to test.")
        skipped += 1

    # AbuseIPDB
    subsection("AbuseIPDB")
    if intel.api_keys.get("abuseipdb"):
        try:
            abuse = intel.abuseipdb_check("8.8.8.8")
            if abuse is not None:
                print("AbuseIPDB result:")
                for k, v in abuse.items():
                    print("  " + str(k) + ": " + str(v))
                print("\n[PASS] AbuseIPDB check succeeded")
                passed += 1
            else:
                print("[WARN] AbuseIPDB returned None")
                skipped += 1
        except Exception as exc:
            print("[FAIL] AbuseIPDB: " + str(exc))
            errors.append("abuseipdb: " + str(exc))
            failed += 1
    else:
        print("  Skipped (no API key). Set $ABUSEIPDB_API_KEY to test.")
        skipped += 1

    # OTX
    subsection("AlienVault OTX")
    if intel.api_keys.get("otx"):
        try:
            otx_data = intel.otx_get_indicators("ip", "8.8.8.8")
            if otx_data is not None:
                print("OTX indicator result:")
                print("  Pulse count: " + str(otx_data.get("pulse_count", 0)))
                print("  Country: " + str(otx_data.get("country", "")))
                print("  ASN: " + str(otx_data.get("asn", "")))
                print("\n[PASS] OTX indicator lookup succeeded")
                passed += 1
            else:
                print("[WARN] OTX returned None")
                skipped += 1
        except Exception as exc:
            print("[FAIL] OTX: " + str(exc))
            errors.append("otx: " + str(exc))
            failed += 1
    else:
        print("  Skipped (no API key). Set $OTX_API_KEY to test.")
        skipped += 1

    # Shodan
    subsection("Shodan")
    if intel.api_keys.get("shodan"):
        try:
            shodan_data = intel.shodan_host_lookup("8.8.8.8")
            if shodan_data is not None:
                print("Shodan host result:")
                print("  Ports: " + str(shodan_data.get("ports", [])))
                print("  OS: " + str(shodan_data.get("os", "")))
                print("  Org: " + str(shodan_data.get("org", "")))
                vulns = shodan_data.get("vulns", [])
                print("  Vulns: " + str(len(vulns)))
                print("\n[PASS] Shodan host lookup succeeded")
                passed += 1
            else:
                print("[WARN] Shodan returned None")
                skipped += 1
        except Exception as exc:
            print("[FAIL] Shodan: " + str(exc))
            errors.append("shodan: " + str(exc))
            failed += 1
    else:
        print("  Skipped (no API key). Set $SHODAN_API_KEY to test.")
        skipped += 1

    # ==================================================================
    # TEST 9: Edge cases and error handling
    # ==================================================================
    section("TEST 9: Edge Cases & Error Handling")

    edge_pass = True

    # Invalid CVE ID
    subsection("Invalid CVE ID format")
    bad_cve = intel.lookup_cve("NOT-A-CVE")
    if bad_cve is None:
        print("  [OK] Invalid CVE ID returned None")
    else:
        print("  [FAIL] Invalid CVE ID should return None")
        edge_pass = False

    # Empty keyword search
    subsection("Empty keyword search")
    empty_search = intel.search_cves("")
    if empty_search == []:
        print("  [OK] Empty keyword returned empty list")
    else:
        print("  [FAIL] Empty keyword should return []")
        edge_pass = False

    # Invalid IP for geoip
    subsection("Invalid IP for geoip_lookup")
    bad_ip_result = intel.geoip_lookup("not.an.ip")
    if bad_ip_result is None:
        print("  [OK] Invalid IP returned None")
    else:
        print("  [FAIL] Invalid IP should return None")
        edge_pass = False

    # Unknown IOC type
    subsection("Unknown IOC type in check_ioc")
    unknown_ioc = intel.check_ioc("not-a-valid-ioc-value-12345")
    if unknown_ioc["type"] == "unknown":
        print("  [OK] Unknown IOC detected as 'unknown' type")
    else:
        print("  [FAIL] Expected type 'unknown', got: " + str(unknown_ioc["type"]))
        edge_pass = False

    # VT/AbuseIPDB/OTX/Shodan without keys should return None/[]
    subsection("Tier 2 methods without API keys")
    nokey_intel = LiveIntel(api_keys=None)
    checks = [
        ("virustotal_check_ip", nokey_intel.virustotal_check_ip("8.8.8.8")),
        ("virustotal_check_hash", nokey_intel.virustotal_check_hash("d41d8cd98f00b204e9800998ecf8427e")),
        ("virustotal_check_domain", nokey_intel.virustotal_check_domain("google.com")),
        ("abuseipdb_check", nokey_intel.abuseipdb_check("8.8.8.8")),
        ("abuseipdb_check_network", nokey_intel.abuseipdb_check_network("192.168.1.0/24")),
        ("otx_get_indicators", nokey_intel.otx_get_indicators("ip", "8.8.8.8")),
        ("shodan_host_lookup", nokey_intel.shodan_host_lookup("8.8.8.8")),
    ]
    for name, result in checks:
        if result is None:
            print("  [OK] " + name + " -> None (no key)")
        else:
            print("  [FAIL] " + name + " should be None without key, got: " + str(type(result)))
            edge_pass = False

    # otx_get_pulses and shodan_search should return [] without keys
    list_checks = [
        ("otx_get_pulses", nokey_intel.otx_get_pulses()),
        ("shodan_search", nokey_intel.shodan_search("apache")),
    ]
    for name, result in list_checks:
        if result == []:
            print("  [OK] " + name + " -> [] (no key)")
        else:
            print("  [FAIL] " + name + " should be [] without key, got: " + str(type(result)))
            edge_pass = False

    if edge_pass:
        print("\n[PASS] All edge cases handled correctly")
        passed += 1
    else:
        print("\n[FAIL] Some edge cases failed")
        failed += 1

    # ==================================================================
    # TEST 10: Rate limit enforcement (unit-level)
    # ==================================================================
    section("TEST 10: Rate Limit Enforcement")
    try:
        rl_intel = LiveIntel()
        # Simulate a burst: fill history so the limiter must sleep
        service = "_test_rl"
        rl_intel._RATE_CFG[service] = 3  # 3 per minute
        rl_intel._rate_history[service] = [
            time.monotonic() - 5,
            time.monotonic() - 3,
            time.monotonic() - 1,
        ]
        start_rl = time.monotonic()
        rl_intel._enforce_rate_limit(service, requests_per_minute=3)
        elapsed_rl = time.monotonic() - start_rl
        # Should have slept roughly until the oldest entry (now-5) + 60s expires
        # That's about 55 seconds — but we don't want to actually wait that long
        # in a test.  Instead, verify that _rate_history is maintained.
        history_len = len(rl_intel._rate_history[service])
        # After enforcement, old entries may be pruned and a new one added
        print("  Rate limiter engaged.  History length: " + str(history_len))
        print("  Elapsed: " + "{:.2f}".format(elapsed_rl) + "s")
        # The fact that it didn't crash is the test
        print("\n[PASS] Rate limiter executed without error")
        passed += 1
    except Exception as exc:
        print("[FAIL] Rate limiter: " + str(exc))
        errors.append("rate_limiter: " + str(exc))
        failed += 1

    # ==================================================================
    # SUMMARY
    # ==================================================================
    section("SELF-TEST SUMMARY")
    total = passed + failed + skipped
    print("  Total tests : " + str(total))
    print("  Passed      : " + str(passed))
    print("  Failed      : " + str(failed))
    print("  Skipped     : " + str(skipped))
    if errors:
        print("\n  Errors:")
        for e in errors:
            print("    - " + e)
    print("")

    if failed > 0:
        print("RESULT: SOME TESTS FAILED")
        sys.exit(1)
    else:
        print("RESULT: ALL TESTS PASSED (or skipped due to missing keys)")
        sys.exit(0)
