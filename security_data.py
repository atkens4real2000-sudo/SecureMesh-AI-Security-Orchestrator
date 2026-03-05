"""
SecureMesh — Security Data Layer.

Comprehensive cybersecurity knowledge base providing CVE entries, IOCs,
compliance framework controls (NIST CSF 2.0, ISO 27001, CMMC Level 2),
simulated network assets, threat actor profiles, and helper functions
for the SecureMesh Enterprise AI Security Orchestrator.

Author: Akintade Akinokun
"""

import hashlib
import random
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass
class CVEEntry:
    """A CVE vulnerability entry."""
    cve_id: str
    description: str
    cvss_score: float
    severity: str
    affected_product: str
    vendor: str
    published_date: str
    references: List[str]
    cwe_id: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id, "description": self.description,
            "cvss_score": self.cvss_score, "severity": self.severity,
            "affected_product": self.affected_product, "vendor": self.vendor,
            "published_date": self.published_date, "references": self.references,
            "cwe_id": self.cwe_id,
        }


@dataclass
class IOCEntry:
    """An Indicator of Compromise."""
    ioc_type: str
    value: str
    threat_type: str
    confidence: float
    first_seen: str
    last_seen: str
    source: str
    tags: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ioc_type": self.ioc_type, "value": self.value,
            "threat_type": self.threat_type, "confidence": self.confidence,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "source": self.source, "tags": self.tags,
        }


@dataclass
class ComplianceControl:
    """A compliance framework control."""
    framework: str
    control_id: str
    control_name: str
    description: str
    category: str
    implementation_guidance: str
    assessment_criteria: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework, "control_id": self.control_id,
            "control_name": self.control_name, "description": self.description,
            "category": self.category,
            "implementation_guidance": self.implementation_guidance,
            "assessment_criteria": self.assessment_criteria,
        }


@dataclass
class NetworkAsset:
    """A network asset in the simulated enterprise."""
    asset_id: str
    hostname: str
    ip_address: str
    os_type: str
    services: List[Dict]
    asset_type: str
    criticality: str
    owner: str
    location: str
    last_scan: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id, "hostname": self.hostname,
            "ip_address": self.ip_address, "os_type": self.os_type,
            "services": self.services, "asset_type": self.asset_type,
            "criticality": self.criticality, "owner": self.owner,
            "location": self.location, "last_scan": self.last_scan,
        }


@dataclass
class PortScanResult:
    """Result of a simulated port scan."""
    port: int
    state: str
    service: str
    version: str
    protocol: str = "tcp"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port, "state": self.state, "service": self.service,
            "version": self.version, "protocol": self.protocol,
        }


@dataclass
class ThreatActor:
    """A threat actor profile."""
    name: str
    aliases: List[str]
    origin: str
    motivation: str
    ttps: List[str]
    associated_iocs: List[str]
    target_sectors: List[str]
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name, "aliases": self.aliases, "origin": self.origin,
            "motivation": self.motivation, "ttps": self.ttps,
            "associated_iocs": self.associated_iocs,
            "target_sectors": self.target_sectors,
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# CVE Database (~50 entries)
# ---------------------------------------------------------------------------

CVE_DATABASE: Dict[str, CVEEntry] = {}

_cve_raw = [
    # CRITICAL (10)
    ("CVE-2024-3400", "PAN-OS GlobalProtect Gateway command injection allowing unauthenticated RCE", 10.0, "CRITICAL", "PAN-OS GlobalProtect", "Palo Alto Networks", "2024-04-12", "CWE-77"),
    ("CVE-2021-44228", "Apache Log4j2 JNDI injection allowing remote code execution (Log4Shell)", 10.0, "CRITICAL", "Apache Log4j2", "Apache", "2021-12-10", "CWE-502"),
    ("CVE-2024-21887", "Ivanti Connect Secure command injection in web component", 9.1, "CRITICAL", "Ivanti Connect Secure", "Ivanti", "2024-01-10", "CWE-77"),
    ("CVE-2023-34362", "MOVEit Transfer SQL injection leading to RCE", 9.8, "CRITICAL", "MOVEit Transfer", "Progress", "2023-05-31", "CWE-89"),
    ("CVE-2024-1709", "ConnectWise ScreenConnect authentication bypass", 10.0, "CRITICAL", "ScreenConnect", "ConnectWise", "2024-02-19", "CWE-288"),
    ("CVE-2023-27997", "FortiGate SSL-VPN heap buffer overflow for RCE", 9.8, "CRITICAL", "FortiOS", "Fortinet", "2023-06-12", "CWE-122"),
    ("CVE-2024-47575", "FortiManager missing authentication for critical function (FortiJump)", 9.8, "CRITICAL", "FortiManager", "Fortinet", "2024-10-23", "CWE-306"),
    ("CVE-2023-4966", "Citrix NetScaler ADC/Gateway buffer overflow (Citrix Bleed)", 9.4, "CRITICAL", "NetScaler ADC", "Citrix", "2023-10-10", "CWE-119"),
    ("CVE-2024-0012", "PAN-OS management interface authentication bypass", 9.8, "CRITICAL", "PAN-OS", "Palo Alto Networks", "2024-11-18", "CWE-287"),
    ("CVE-2023-44228", "Apache Struts file upload path traversal leading to RCE", 9.8, "CRITICAL", "Apache Struts", "Apache", "2023-12-07", "CWE-22"),
    # HIGH (15)
    ("CVE-2024-23897", "Jenkins CLI arbitrary file read via args4j parsing", 8.8, "HIGH", "Jenkins", "Jenkins", "2024-01-24", "CWE-22"),
    ("CVE-2023-46805", "Ivanti Connect Secure authentication bypass", 8.2, "HIGH", "Ivanti Connect Secure", "Ivanti", "2024-01-10", "CWE-287"),
    ("CVE-2024-21762", "FortiOS out-of-bound write in SSL VPN", 8.6, "HIGH", "FortiOS", "Fortinet", "2024-02-08", "CWE-787"),
    ("CVE-2023-22515", "Atlassian Confluence broken access control", 8.8, "HIGH", "Confluence", "Atlassian", "2023-10-04", "CWE-284"),
    ("CVE-2024-27198", "JetBrains TeamCity authentication bypass", 8.1, "HIGH", "TeamCity", "JetBrains", "2024-03-04", "CWE-287"),
    ("CVE-2023-42793", "JetBrains TeamCity RCE via authentication bypass", 8.8, "HIGH", "TeamCity", "JetBrains", "2023-09-29", "CWE-287"),
    ("CVE-2024-6387", "OpenSSH regreSSHion race condition leading to RCE", 8.1, "HIGH", "OpenSSH", "OpenBSD", "2024-07-01", "CWE-362"),
    ("CVE-2024-4577", "PHP-CGI argument injection on Windows", 8.8, "HIGH", "PHP", "PHP Group", "2024-06-06", "CWE-78"),
    ("CVE-2023-36884", "Microsoft Office HTML RCE via crafted documents", 8.3, "HIGH", "Microsoft Office", "Microsoft", "2023-07-11", "CWE-79"),
    ("CVE-2024-38077", "Windows Remote Desktop Licensing Service RCE", 8.8, "HIGH", "Windows Server", "Microsoft", "2024-07-09", "CWE-122"),
    ("CVE-2023-20198", "Cisco IOS XE Web UI privilege escalation", 8.6, "HIGH", "IOS XE", "Cisco", "2023-10-16", "CWE-269"),
    ("CVE-2024-3094", "XZ Utils backdoor in liblzma (supply chain)", 8.6, "HIGH", "XZ Utils", "Tukaani", "2024-03-29", "CWE-506"),
    ("CVE-2023-38831", "WinRAR code execution via crafted archives", 7.8, "HIGH", "WinRAR", "RARLAB", "2023-08-23", "CWE-345"),
    ("CVE-2024-20353", "Cisco ASA/FTD denial of service and command injection", 8.6, "HIGH", "Cisco ASA", "Cisco", "2024-04-24", "CWE-77"),
    ("CVE-2023-48788", "Fortinet FortiClient EMS SQL injection", 8.8, "HIGH", "FortiClient EMS", "Fortinet", "2024-03-12", "CWE-89"),
    # MEDIUM (15)
    ("CVE-2024-29824", "Ivanti EPM SQL injection in core server", 6.7, "MEDIUM", "Ivanti EPM", "Ivanti", "2024-05-21", "CWE-89"),
    ("CVE-2023-35078", "Ivanti EPMM authentication bypass", 6.5, "MEDIUM", "Ivanti EPMM", "Ivanti", "2023-07-24", "CWE-287"),
    ("CVE-2024-5806", "MOVEit Transfer improper authentication", 6.1, "MEDIUM", "MOVEit Transfer", "Progress", "2024-06-25", "CWE-287"),
    ("CVE-2023-29357", "Microsoft SharePoint privilege escalation", 6.5, "MEDIUM", "SharePoint", "Microsoft", "2023-06-13", "CWE-269"),
    ("CVE-2024-30088", "Windows kernel elevation of privilege", 6.8, "MEDIUM", "Windows", "Microsoft", "2024-06-11", "CWE-269"),
    ("CVE-2023-35082", "Ivanti Sentry authentication bypass", 5.3, "MEDIUM", "Ivanti Sentry", "Ivanti", "2023-08-21", "CWE-287"),
    ("CVE-2024-22024", "Ivanti Connect Secure XXE injection", 5.5, "MEDIUM", "Ivanti Connect Secure", "Ivanti", "2024-02-08", "CWE-611"),
    ("CVE-2023-28771", "Zyxel firewall OS command injection", 6.8, "MEDIUM", "Zyxel Firewalls", "Zyxel", "2023-04-28", "CWE-78"),
    ("CVE-2024-21893", "Ivanti Connect Secure SSRF in SAML component", 5.4, "MEDIUM", "Ivanti Connect Secure", "Ivanti", "2024-01-31", "CWE-918"),
    ("CVE-2023-44487", "HTTP/2 Rapid Reset DDoS attack vector", 5.3, "MEDIUM", "HTTP/2", "Various", "2023-10-10", "CWE-400"),
    ("CVE-2024-37085", "VMware ESXi Active Directory integration bypass", 6.3, "MEDIUM", "VMware ESXi", "VMware", "2024-06-25", "CWE-287"),
    ("CVE-2023-27524", "Apache Superset default SECRET_KEY", 5.4, "MEDIUM", "Apache Superset", "Apache", "2023-04-24", "CWE-1188"),
    ("CVE-2024-9264", "Grafana SQL injection in SQL Expressions", 6.5, "MEDIUM", "Grafana", "Grafana Labs", "2024-10-18", "CWE-89"),
    ("CVE-2023-22527", "Atlassian Confluence template injection", 6.8, "MEDIUM", "Confluence", "Atlassian", "2024-01-16", "CWE-94"),
    ("CVE-2024-43044", "Jenkins Remoting library arbitrary file read", 6.5, "MEDIUM", "Jenkins", "Jenkins", "2024-08-07", "CWE-22"),
    # LOW (10)
    ("CVE-2023-40217", "Python TLS handshake bypass via data before STARTTLS", 3.7, "LOW", "CPython", "Python", "2023-08-25", "CWE-295"),
    ("CVE-2024-28849", "Node.js follow-redirects leaks Authorization header", 3.5, "LOW", "follow-redirects", "Node.js", "2024-03-14", "CWE-200"),
    ("CVE-2023-36049", ".NET System.Net.Http CRLF injection", 3.3, "LOW", ".NET", "Microsoft", "2023-11-14", "CWE-93"),
    ("CVE-2024-22243", "Spring Framework URL parsing discrepancy", 3.1, "LOW", "Spring Framework", "VMware", "2024-02-23", "CWE-601"),
    ("CVE-2023-5363", "OpenSSL incorrect cipher key and IV length processing", 3.7, "LOW", "OpenSSL", "OpenSSL", "2023-10-25", "CWE-684"),
    ("CVE-2024-21626", "runc container breakout via leaked file descriptors", 3.6, "LOW", "runc", "Open Containers", "2024-01-31", "CWE-403"),
    ("CVE-2023-32233", "Linux kernel netfilter nf_tables use-after-free", 3.8, "LOW", "Linux Kernel", "Linux", "2023-05-08", "CWE-416"),
    ("CVE-2024-1086", "Linux kernel netfilter nf_tables use-after-free", 3.9, "LOW", "Linux Kernel", "Linux", "2024-01-31", "CWE-416"),
    ("CVE-2023-38408", "OpenSSH PKCS#11 provider remote code execution", 3.5, "LOW", "OpenSSH", "OpenBSD", "2023-07-19", "CWE-426"),
    ("CVE-2024-31497", "PuTTY ECDSA nonce bias allowing key recovery", 3.3, "LOW", "PuTTY", "PuTTY", "2024-04-15", "CWE-338"),
]

for _row in _cve_raw:
    _id, _desc, _cvss, _sev, _prod, _vendor, _date, _cwe = _row
    CVE_DATABASE[_id] = CVEEntry(
        cve_id=_id, description=_desc, cvss_score=_cvss, severity=_sev,
        affected_product=_prod, vendor=_vendor, published_date=_date,
        references=[f"https://nvd.nist.gov/vuln/detail/{_id}"],
        cwe_id=_cwe,
    )


# ---------------------------------------------------------------------------
# IOC Database (~40 entries)
# ---------------------------------------------------------------------------

def _sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()

IOC_DATABASE: List[IOCEntry] = [
    # IPs — RFC 5737 test ranges
    IOCEntry("ip", "192.0.2.100", "c2", 0.95, "2024-01-15", "2024-06-10", "ThreatFeed-Alpha", ["apt", "cobalt-strike"]),
    IOCEntry("ip", "192.0.2.101", "malware", 0.88, "2024-02-20", "2024-07-05", "ThreatFeed-Alpha", ["emotet", "banking-trojan"]),
    IOCEntry("ip", "192.0.2.102", "c2", 0.92, "2024-03-01", "2024-08-15", "ThreatFeed-Beta", ["apt28", "fancy-bear"]),
    IOCEntry("ip", "198.51.100.10", "botnet", 0.85, "2024-01-10", "2024-09-01", "ThreatFeed-Alpha", ["mirai", "iot-botnet"]),
    IOCEntry("ip", "198.51.100.11", "c2", 0.91, "2024-04-05", "2024-10-20", "ThreatFeed-Gamma", ["sliver", "c2-framework"]),
    IOCEntry("ip", "198.51.100.12", "cryptominer", 0.78, "2024-05-15", "2024-11-01", "ThreatFeed-Beta", ["xmrig", "monero"]),
    IOCEntry("ip", "203.0.113.50", "ransomware", 0.94, "2024-02-01", "2024-08-30", "ThreatFeed-Alpha", ["lockbit", "ransomware"]),
    IOCEntry("ip", "203.0.113.51", "phishing", 0.72, "2024-06-01", "2024-12-01", "ThreatFeed-Beta", ["credential-harvest"]),
    IOCEntry("ip", "203.0.113.52", "c2", 0.89, "2024-03-20", "2024-09-15", "ThreatFeed-Gamma", ["havoc", "c2-framework"]),
    IOCEntry("ip", "192.0.2.200", "malware", 0.83, "2024-07-01", "2024-12-15", "ThreatFeed-Alpha", ["asyncrat", "rat"]),
    # Domains — safe TLDs
    IOCEntry("domain", "evil-payload.example.com", "c2", 0.96, "2024-01-05", "2024-07-20", "ThreatFeed-Alpha", ["cobalt-strike", "beacon"]),
    IOCEntry("domain", "update-service.test", "malware", 0.87, "2024-02-10", "2024-08-01", "ThreatFeed-Beta", ["dropper", "malware-delivery"]),
    IOCEntry("domain", "login-verify.invalid", "phishing", 0.93, "2024-03-15", "2024-09-10", "ThreatFeed-Alpha", ["credential-harvest", "o365-phish"]),
    IOCEntry("domain", "cdn-static.example.com", "c2", 0.81, "2024-04-20", "2024-10-05", "ThreatFeed-Gamma", ["dga", "dns-tunnel"]),
    IOCEntry("domain", "secure-update.test", "malware", 0.76, "2024-05-01", "2024-11-15", "ThreatFeed-Beta", ["supply-chain", "trojanized"]),
    IOCEntry("domain", "mail-auth.invalid", "phishing", 0.90, "2024-06-10", "2024-12-01", "ThreatFeed-Alpha", ["spear-phish", "bec"]),
    IOCEntry("domain", "api-gateway.example.com", "c2", 0.84, "2024-07-15", "2025-01-10", "ThreatFeed-Gamma", ["api-abuse", "exfiltration"]),
    IOCEntry("domain", "crypto-pool.test", "cryptominer", 0.79, "2024-08-01", "2025-01-20", "ThreatFeed-Beta", ["xmrig", "stratum"]),
    IOCEntry("domain", "storage-sync.invalid", "ransomware", 0.91, "2024-03-05", "2024-09-25", "ThreatFeed-Alpha", ["ransomware", "data-exfil"]),
    IOCEntry("domain", "vpn-gateway.example.com", "c2", 0.86, "2024-09-01", "2025-02-01", "ThreatFeed-Gamma", ["vpn-exploit", "lateral"]),
    # Hashes
    IOCEntry("hash", _sha256("emotet_sample_001"), "malware", 0.97, "2024-01-20", "2024-06-15", "ThreatFeed-Alpha", ["emotet", "banking-trojan"]),
    IOCEntry("hash", _sha256("cobalt_beacon_002"), "c2", 0.95, "2024-02-15", "2024-07-20", "ThreatFeed-Alpha", ["cobalt-strike", "beacon"]),
    IOCEntry("hash", _sha256("lockbit3_ransom_003"), "ransomware", 0.98, "2024-03-10", "2024-08-25", "ThreatFeed-Beta", ["lockbit3", "ransomware"]),
    IOCEntry("hash", _sha256("xmrig_miner_004"), "cryptominer", 0.82, "2024-04-05", "2024-09-10", "ThreatFeed-Gamma", ["xmrig", "cryptojacking"]),
    IOCEntry("hash", _sha256("asyncrat_005"), "malware", 0.90, "2024-05-20", "2024-10-15", "ThreatFeed-Alpha", ["asyncrat", "rat"]),
    IOCEntry("hash", _sha256("sliver_implant_006"), "c2", 0.88, "2024-06-15", "2024-11-20", "ThreatFeed-Beta", ["sliver", "c2-implant"]),
    IOCEntry("hash", _sha256("qakbot_dll_007"), "malware", 0.93, "2024-07-01", "2024-12-05", "ThreatFeed-Alpha", ["qakbot", "loader"]),
    IOCEntry("hash", _sha256("mimikatz_008"), "malware", 0.96, "2024-01-01", "2025-01-15", "ThreatFeed-Gamma", ["mimikatz", "credential-dump"]),
    IOCEntry("hash", _sha256("havoc_demon_009"), "c2", 0.87, "2024-08-10", "2025-01-20", "ThreatFeed-Beta", ["havoc", "demon"]),
    IOCEntry("hash", _sha256("blackcat_010"), "ransomware", 0.94, "2024-02-25", "2024-08-30", "ThreatFeed-Alpha", ["alphv", "blackcat"]),
    # URLs
    IOCEntry("url", "https://evil-payload.example.com/stage2.bin", "malware", 0.94, "2024-01-25", "2024-07-10", "ThreatFeed-Alpha", ["stage2", "dropper"]),
    IOCEntry("url", "https://login-verify.invalid/o365/signin.php", "phishing", 0.96, "2024-03-20", "2024-09-15", "ThreatFeed-Beta", ["o365-phish", "credential-harvest"]),
    IOCEntry("url", "https://cdn-static.example.com/update.exe", "malware", 0.85, "2024-04-15", "2024-10-01", "ThreatFeed-Gamma", ["fake-update", "malware"]),
    IOCEntry("url", "https://storage-sync.invalid/encrypt.ps1", "ransomware", 0.92, "2024-05-10", "2024-11-05", "ThreatFeed-Alpha", ["ransomware", "powershell"]),
    # Emails
    IOCEntry("email", "admin@evil-payload.example.com", "phishing", 0.81, "2024-02-05", "2024-08-20", "ThreatFeed-Alpha", ["spear-phish", "bec"]),
    IOCEntry("email", "support@login-verify.invalid", "phishing", 0.89, "2024-06-20", "2024-12-10", "ThreatFeed-Beta", ["credential-harvest"]),
    IOCEntry("email", "noreply@secure-update.test", "malware", 0.77, "2024-07-25", "2025-01-05", "ThreatFeed-Gamma", ["malware-delivery", "attachment"]),
    IOCEntry("email", "billing@mail-auth.invalid", "phishing", 0.91, "2024-08-15", "2025-02-01", "ThreatFeed-Alpha", ["invoice-scam", "bec"]),
    IOCEntry("email", "security@vpn-gateway.example.com", "phishing", 0.74, "2024-09-10", "2025-01-25", "ThreatFeed-Beta", ["vpn-lure", "credential-harvest"]),
    IOCEntry("email", "it-helpdesk@crypto-pool.test", "phishing", 0.68, "2024-10-01", "2025-02-10", "ThreatFeed-Gamma", ["social-engineering"]),
]


# ---------------------------------------------------------------------------
# NIST CSF 2.0 Controls (~30)
# ---------------------------------------------------------------------------

NIST_CSF_CONTROLS: Dict[str, ComplianceControl] = {}

_nist_raw = [
    # GOVERN
    ("GV.OC-01", "Organizational Context", "The organizational mission is understood and informs cybersecurity risk management", "GOVERN", "Document organizational mission, stakeholder expectations, and legal/regulatory requirements that inform cybersecurity strategy", ["Mission statement documented", "Stakeholder requirements identified", "Legal obligations catalogued"]),
    ("GV.RM-01", "Risk Management Strategy", "Risk management objectives are established and expressed as risk appetite statements", "GOVERN", "Establish and communicate organizational risk tolerances and appetite across business units", ["Risk appetite statement exists", "Risk tolerances defined per BU", "Board-approved risk framework"]),
    ("GV.SC-01", "Supply Chain Risk Management", "Cybersecurity supply chain risk management processes are established", "GOVERN", "Integrate supply chain risk management into procurement and vendor management processes", ["Vendor risk assessment process", "Supply chain security requirements in contracts", "Third-party monitoring program"]),
    ("GV.PO-01", "Policy", "Organizational cybersecurity policy is established based on organizational context", "GOVERN", "Develop, approve, and communicate comprehensive cybersecurity policies", ["Policy documents current", "Annual review completed", "Staff acknowledgment records"]),
    ("GV.RR-01", "Roles and Responsibilities", "Organizational leadership is responsible and accountable for cybersecurity risk", "GOVERN", "Define clear roles, responsibilities, and authorities for cybersecurity across the organization", ["RACI matrix documented", "CISO role defined", "Board oversight established"]),
    # IDENTIFY
    ("ID.AM-01", "Asset Management", "Inventories of hardware managed by the organization are maintained", "IDENTIFY", "Maintain accurate and current inventory of all organizational hardware assets", ["Hardware inventory complete", "Automated discovery tools deployed", "Quarterly reconciliation performed"]),
    ("ID.AM-02", "Software Asset Management", "Inventories of software and services managed by the organization are maintained", "IDENTIFY", "Maintain comprehensive inventory of software, firmware, and services", ["Software inventory current", "License compliance verified", "Shadow IT discovery active"]),
    ("ID.RA-01", "Risk Assessment", "Vulnerabilities in assets are identified, validated, and recorded", "IDENTIFY", "Conduct regular vulnerability scanning and assessment of organizational assets", ["Vulnerability scans weekly", "Penetration tests annual", "Risk register maintained"]),
    ("ID.RA-02", "Threat Intelligence", "Cyber threat intelligence is received from information sharing forums and sources", "IDENTIFY", "Subscribe to and integrate threat intelligence feeds relevant to organizational risk profile", ["Threat feeds integrated", "ISACs membership active", "Intelligence analysis routine"]),
    ("ID.IM-01", "Improvement", "Improvements are identified from security test and exercise results", "IDENTIFY", "Conduct regular security assessments and exercises, track remediation of findings", ["Lessons learned documented", "Remediation tracked", "Metrics reported quarterly"]),
    # PROTECT
    ("PR.AA-01", "Identity Management and Access Control", "Identities and credentials for authorized users and services are managed", "PROTECT", "Implement identity lifecycle management including provisioning, review, and deprovisioning", ["MFA enforced", "Access reviews quarterly", "Privileged access managed"]),
    ("PR.DS-01", "Data Security", "The confidentiality, integrity, and availability of data-at-rest is protected", "PROTECT", "Implement encryption, access controls, and integrity mechanisms for stored data", ["Encryption at rest enabled", "Classification scheme applied", "DLP controls active"]),
    ("PR.DS-02", "Data in Transit", "The confidentiality, integrity, and availability of data-in-transit is protected", "PROTECT", "Enforce TLS/encryption for all data transmission and implement network segmentation", ["TLS 1.2+ enforced", "VPN for remote access", "Network segmentation implemented"]),
    ("PR.PS-01", "Platform Security", "The hardware, software, and services of physical and virtual platforms are managed", "PROTECT", "Implement secure configuration baselines and patch management for all platforms", ["CIS benchmarks applied", "Patch SLA defined", "Hardening standards documented"]),
    ("PR.IR-01", "Technology Infrastructure Resilience", "Security architectures are managed with current risk environment", "PROTECT", "Design and maintain resilient security architecture aligned with threat landscape", ["Architecture reviewed annually", "Defense-in-depth implemented", "Zero trust roadmap active"]),
    # DETECT
    ("DE.CM-01", "Continuous Monitoring", "Networks and network services are monitored to find potentially adverse events", "DETECT", "Deploy network monitoring, IDS/IPS, and SIEM for continuous threat detection", ["SIEM deployed and tuned", "Network IDS active", "24/7 SOC monitoring"]),
    ("DE.CM-02", "Physical Environment Monitoring", "The physical environment is monitored to find potentially adverse events", "DETECT", "Monitor physical access and environmental controls at data centers and facilities", ["CCTV monitoring active", "Environmental sensors deployed", "Physical access logged"]),
    ("DE.AE-01", "Adverse Event Analysis", "Anomalies, indicators of compromise, and other potentially adverse events are analyzed", "DETECT", "Implement analytics and correlation capabilities for security event analysis", ["UEBA deployed", "IOC correlation automated", "Alert triage SLA defined"]),
    ("DE.AE-02", "Event Correlation", "Potentially adverse events are analyzed to better understand associated activities", "DETECT", "Correlate events across multiple data sources to identify attack patterns", ["Cross-source correlation active", "Kill chain mapping enabled", "Automated enrichment configured"]),
    # RESPOND
    ("RS.MA-01", "Incident Management", "The incident response plan is executed in coordination with relevant third parties", "RESPOND", "Maintain and test incident response plan with defined procedures and communication channels", ["IR plan tested annually", "Tabletop exercises conducted", "Third-party coordination established"]),
    ("RS.AN-01", "Incident Analysis", "Investigations are conducted to ensure effective response and support forensics", "RESPOND", "Perform forensic analysis and root cause investigation for security incidents", ["Forensic tools available", "Chain of custody maintained", "Root cause documented"]),
    ("RS.CO-01", "Incident Reporting", "Internal and external stakeholders are notified of incidents", "RESPOND", "Establish communication procedures for incident notification to stakeholders and regulators", ["Notification procedures defined", "Regulatory reporting timelines met", "Stakeholder communication templates ready"]),
    ("RS.MI-01", "Incident Mitigation", "Incidents are contained and mitigated", "RESPOND", "Implement containment, eradication, and recovery procedures for different incident types", ["Containment playbooks defined", "Automated isolation capable", "Recovery procedures tested"]),
    # RECOVER
    ("RC.RP-01", "Recovery Planning", "The recovery plan is executed during or after an incident", "RECOVER", "Maintain and test disaster recovery and business continuity plans", ["DR plan tested semi-annually", "RTO/RPO defined per system", "Backup integrity verified"]),
    ("RC.CO-01", "Recovery Communication", "Restoration activities and progress are communicated to stakeholders", "RECOVER", "Communicate recovery status and timeline to affected stakeholders and management", ["Status updates during recovery", "Post-incident report generated", "Lessons learned shared"]),
]

for _row in _nist_raw:
    _cid, _name, _desc, _cat, _guide, _criteria = _row
    NIST_CSF_CONTROLS[_cid] = ComplianceControl(
        framework="NIST CSF 2.0", control_id=_cid, control_name=_name,
        description=_desc, category=_cat,
        implementation_guidance=_guide, assessment_criteria=_criteria,
    )


# ---------------------------------------------------------------------------
# ISO 27001:2022 Annex A Controls (~25)
# ---------------------------------------------------------------------------

ISO_27001_CONTROLS: Dict[str, ComplianceControl] = {}

_iso_raw = [
    # A.5 Organizational
    ("A.5.1", "Policies for Information Security", "Information security policy and topic-specific policies shall be defined and approved", "Organizational", "Develop, review, and communicate information security policies aligned with business objectives", ["Policy approved by management", "Annual review completed", "Staff awareness confirmed"]),
    ("A.5.2", "Information Security Roles", "Information security roles and responsibilities shall be defined and allocated", "Organizational", "Assign clear information security responsibilities across all relevant roles", ["Roles documented in JDs", "RACI matrix current", "Accountability established"]),
    ("A.5.7", "Threat Intelligence", "Information about threats shall be collected and analyzed", "Organizational", "Establish threat intelligence collection and analysis capability", ["Threat feeds subscribed", "Analysis reports produced", "Intelligence shared with stakeholders"]),
    ("A.5.23", "Information Security for Cloud Services", "Processes for acquisition, use, and exit from cloud services shall be managed", "Organizational", "Implement cloud security governance including shared responsibility model", ["Cloud security policy defined", "CSP assessments completed", "Exit strategy documented"]),
    ("A.5.29", "Information Security During Disruption", "Organization shall plan how to maintain security during disruption", "Organizational", "Integrate information security requirements into business continuity plans", ["Security in BCP documented", "Tested during DR exercises", "Alternative controls defined"]),
    # A.6 People
    ("A.6.1", "Screening", "Background verification checks shall be carried out on candidates", "People", "Implement pre-employment screening proportional to role sensitivity", ["Background checks completed", "Reference checks performed", "Screening policy documented"]),
    ("A.6.3", "Information Security Awareness", "Personnel shall receive appropriate security awareness education and training", "People", "Deliver regular security awareness training covering current threats and policies", ["Annual training completed", "Phishing simulations conducted", "Training records maintained"]),
    ("A.6.5", "Responsibilities After Termination", "Information security responsibilities that remain valid after termination shall be enforced", "People", "Define and communicate ongoing security obligations for departing personnel", ["NDA obligations communicated", "Access revocation immediate", "Asset return confirmed"]),
    # A.7 Physical
    ("A.7.1", "Physical Security Perimeters", "Security perimeters shall be defined to protect areas containing information", "Physical", "Establish physical security zones with appropriate access controls", ["Perimeters defined", "Access control systems deployed", "Zones documented"]),
    ("A.7.4", "Physical Security Monitoring", "Premises shall be continuously monitored for unauthorized physical access", "Physical", "Deploy surveillance and monitoring systems for critical facilities", ["CCTV coverage adequate", "Monitoring 24/7", "Alerts configured"]),
    # A.8 Technological
    ("A.8.1", "User Endpoint Devices", "Information stored on, processed by, or accessible via user endpoint devices shall be protected", "Technological", "Implement endpoint protection including EDR, encryption, and secure configuration", ["EDR deployed on all endpoints", "Disk encryption enforced", "USB controls active"]),
    ("A.8.5", "Secure Authentication", "Secure authentication technologies shall be established", "Technological", "Implement strong authentication mechanisms including MFA for all access", ["MFA for all users", "Password policy enforced", "Adaptive authentication where appropriate"]),
    ("A.8.7", "Protection Against Malware", "Protection against malware shall be implemented", "Technological", "Deploy and maintain anti-malware solutions with automatic updates", ["AV/EDR on all systems", "Signatures updated", "Behavioral analysis enabled"]),
    ("A.8.8", "Management of Technical Vulnerabilities", "Information about technical vulnerabilities shall be obtained and remediated", "Technological", "Implement vulnerability management program with regular scanning and patching", ["Weekly vulnerability scans", "Critical patches within 72h", "Risk-based prioritization"]),
    ("A.8.9", "Configuration Management", "Configurations of hardware, software, services, and networks shall be managed", "Technological", "Establish and maintain secure configuration baselines for all system types", ["Baselines documented", "CIS benchmarks applied", "Drift detection active"]),
    ("A.8.11", "Data Masking", "Data masking shall be applied in accordance with topic-specific policy", "Technological", "Implement data masking for sensitive data in non-production environments", ["Masking rules defined", "Non-prod data masked", "PII protection verified"]),
    ("A.8.12", "Data Leakage Prevention", "Data leakage prevention measures shall be applied to systems containing sensitive information", "Technological", "Deploy DLP controls for email, web, and endpoint data transfer channels", ["DLP policies configured", "Channels monitored", "Incident response for DLP alerts"]),
    ("A.8.15", "Logging", "Logs that record activities, exceptions, and information security events shall be produced", "Technological", "Implement comprehensive logging with centralized collection and protection", ["Centralized logging active", "Log retention 12 months", "Log integrity protected"]),
    ("A.8.16", "Monitoring Activities", "Networks, systems, and applications shall be monitored for anomalous behavior", "Technological", "Deploy monitoring solutions with alerting for anomalous and malicious activity", ["SIEM operational", "Use cases developed", "Alert triage process defined"]),
    ("A.8.20", "Networks Security", "Networks and network devices shall be secured and managed", "Technological", "Implement network security controls including segmentation, filtering, and monitoring", ["Segmentation implemented", "Firewall rules reviewed", "Network monitoring active"]),
    ("A.8.23", "Web Filtering", "Access to external websites shall be managed to reduce exposure", "Technological", "Implement web filtering to block access to known malicious and inappropriate content", ["Web filter deployed", "Categories configured", "Exceptions documented"]),
    ("A.8.24", "Use of Cryptography", "Rules for the effective use of cryptography shall be defined and implemented", "Technological", "Establish cryptographic standards and implement encryption for data protection", ["Crypto standards documented", "Key management defined", "TLS 1.2+ enforced"]),
    ("A.8.25", "Secure Development Life Cycle", "Rules for the secure development of software shall be established", "Technological", "Integrate security into SDLC including secure coding, SAST, DAST, and code review", ["Secure coding guidelines", "SAST/DAST in pipeline", "Security code reviews conducted"]),
    ("A.8.28", "Secure Coding", "Secure coding principles shall be applied to software development", "Technological", "Enforce secure coding practices and conduct regular code security reviews", ["OWASP Top 10 addressed", "Code review process defined", "Developer security training"]),
    ("A.8.34", "Protection of Information During Audit Testing", "Audit tests shall be planned to minimize impact on operations", "Technological", "Plan and conduct audit activities with minimal disruption to business operations", ["Audit scope agreed", "Testing windows defined", "Production safeguards active"]),
]

for _row in _iso_raw:
    _cid, _name, _desc, _cat, _guide, _criteria = _row
    ISO_27001_CONTROLS[_cid] = ComplianceControl(
        framework="ISO 27001:2022", control_id=_cid, control_name=_name,
        description=_desc, category=_cat,
        implementation_guidance=_guide, assessment_criteria=_criteria,
    )


# ---------------------------------------------------------------------------
# CMMC Level 2 Practices (~20)
# ---------------------------------------------------------------------------

CMMC_CONTROLS: Dict[str, ComplianceControl] = {}

_cmmc_raw = [
    ("AC.L2-3.1.1", "Authorized Access Control", "Limit system access to authorized users", "Access Control", "Implement access control policies that restrict system access to authorized individuals", ["User access lists maintained", "Access request process documented", "Quarterly access reviews"]),
    ("AC.L2-3.1.2", "Transaction and Function Control", "Limit system access to the types of transactions authorized", "Access Control", "Enforce separation of duties and limit user access to authorized transactions", ["Role-based access implemented", "Function-level controls active", "SoD matrix documented"]),
    ("AC.L2-3.1.5", "Least Privilege", "Employ the principle of least privilege", "Access Control", "Grant minimum necessary permissions for users to perform their duties", ["Least privilege enforced", "Admin accounts restricted", "Privilege escalation monitored"]),
    ("AC.L2-3.1.12", "Remote Access Control", "Monitor and control remote access sessions", "Access Control", "Implement secure remote access with monitoring, encryption, and session controls", ["VPN with MFA required", "Session monitoring active", "Remote access policy enforced"]),
    ("AU.L2-3.3.1", "System Auditing", "Create and retain system audit logs and records", "Audit and Accountability", "Implement comprehensive audit logging across all systems processing CUI", ["Audit logging enabled", "Retention policy 1+ years", "Log integrity protected"]),
    ("AU.L2-3.3.2", "User Accountability", "Ensure actions of individual users can be traced", "Audit and Accountability", "Maintain audit trails that uniquely identify individual user actions", ["Individual accountability ensured", "Shared accounts eliminated", "Audit trail complete"]),
    ("CM.L2-3.4.1", "System Baselining", "Establish and maintain baseline configurations", "Configuration Management", "Define and maintain secure configuration baselines for all system types", ["Baselines documented", "Deviation detection active", "Change control process defined"]),
    ("CM.L2-3.4.2", "Security Configuration Enforcement", "Establish and enforce security configuration settings", "Configuration Management", "Enforce security configurations using automated tools and regular compliance checks", ["Automated enforcement tools", "Compliance scanning regular", "Exceptions documented"]),
    ("IA.L2-3.5.1", "Identification", "Identify system users, processes, and devices", "Identification and Authentication", "Uniquely identify all users, processes, and devices accessing CUI systems", ["Unique user IDs assigned", "Service accounts documented", "Device identification active"]),
    ("IA.L2-3.5.2", "Authentication", "Authenticate identities of users, processes, and devices", "Identification and Authentication", "Implement strong authentication mechanisms for all access to CUI systems", ["MFA for all CUI access", "Certificate-based for services", "Password complexity enforced"]),
    ("IR.L2-3.6.1", "Incident Handling", "Establish an operational incident-handling capability", "Incident Response", "Develop and maintain incident response capability for detecting and responding to incidents", ["IR plan documented", "IR team identified", "Playbooks for common scenarios"]),
    ("IR.L2-3.6.2", "Incident Reporting", "Track, document, and report incidents", "Incident Response", "Implement incident tracking system and reporting procedures for security events", ["Ticketing system active", "Reporting to DIB-CS", "Metrics tracked and reported"]),
    ("MA.L2-3.7.1", "System Maintenance", "Perform maintenance on organizational systems", "Maintenance", "Implement timely maintenance including patching and hardware servicing", ["Patch management active", "Maintenance windows defined", "Change records maintained"]),
    ("MP.L2-3.8.1", "Media Protection", "Protect system media containing CUI", "Media Protection", "Implement physical and logical protections for media containing CUI", ["Media encryption enforced", "Secure disposal procedures", "Media inventory maintained"]),
    ("PE.L2-3.10.1", "Physical Access Control", "Limit physical access to organizational systems", "Physical Protection", "Control physical access to facilities housing CUI systems", ["Access control systems", "Visitor management process", "Physical security monitoring"]),
    ("RA.L2-3.11.1", "Risk Assessment", "Periodically assess risk to operations and assets", "Risk Assessment", "Conduct regular risk assessments covering threats, vulnerabilities, and impact", ["Annual risk assessment", "Risk register maintained", "Remediation tracked"]),
    ("SC.L2-3.13.1", "Boundary Protection", "Monitor, control, and protect communications at system boundaries", "System and Communications Protection", "Implement boundary protection devices and monitoring at all network perimeters", ["Firewalls at boundaries", "IDS/IPS deployed", "Traffic monitoring active"]),
    ("SC.L2-3.13.8", "CUI Encryption in Transit", "Implement cryptographic mechanisms to prevent disclosure of CUI during transmission", "System and Communications Protection", "Encrypt all CUI in transit using FIPS-validated cryptographic modules", ["TLS 1.2+ for CUI transit", "FIPS 140-2 validated", "VPN for remote CUI access"]),
    ("SI.L2-3.14.1", "Flaw Remediation", "Identify, report, and correct system flaws in a timely manner", "System and Information Integrity", "Implement vulnerability management with timely remediation of identified flaws", ["Vulnerability scanning active", "Patch SLAs defined", "Critical fixes within 72h"]),
    ("SI.L2-3.14.2", "Malicious Code Protection", "Provide protection from malicious code at designated locations", "System and Information Integrity", "Deploy anti-malware at system entry points and endpoints with automated updates", ["Anti-malware on all endpoints", "Real-time scanning enabled", "Signature updates automated"]),
]

for _row in _cmmc_raw:
    _cid, _name, _desc, _cat, _guide, _criteria = _row
    CMMC_CONTROLS[_cid] = ComplianceControl(
        framework="CMMC Level 2", control_id=_cid, control_name=_name,
        description=_desc, category=_cat,
        implementation_guidance=_guide, assessment_criteria=_criteria,
    )


# ---------------------------------------------------------------------------
# Sample Network (~15 assets)
# ---------------------------------------------------------------------------

SAMPLE_NETWORK: List[NetworkAsset] = [
    NetworkAsset("asset-001", "web-prod-01", "10.0.1.10", "Ubuntu 22.04 LTS",
                 [{"port": 80, "service": "http", "version": "nginx/1.24.0"}, {"port": 443, "service": "https", "version": "nginx/1.24.0"}, {"port": 22, "service": "ssh", "version": "OpenSSH 9.3"}],
                 "server", "critical", "WebOps Team", "DC-East Rack A3", "2025-02-01"),
    NetworkAsset("asset-002", "web-prod-02", "10.0.1.11", "Ubuntu 22.04 LTS",
                 [{"port": 80, "service": "http", "version": "Apache/2.4.58"}, {"port": 443, "service": "https", "version": "Apache/2.4.58"}, {"port": 22, "service": "ssh", "version": "OpenSSH 9.3"}],
                 "server", "critical", "WebOps Team", "DC-East Rack A4", "2025-02-01"),
    NetworkAsset("asset-003", "db-primary", "10.0.1.20", "Ubuntu 22.04 LTS",
                 [{"port": 3306, "service": "mysql", "version": "MySQL 8.0.36"}, {"port": 22, "service": "ssh", "version": "OpenSSH 9.3"}],
                 "server", "critical", "DBA Team", "DC-East Rack B1", "2025-02-01"),
    NetworkAsset("asset-004", "db-replica", "10.0.1.21", "Ubuntu 22.04 LTS",
                 [{"port": 5432, "service": "postgresql", "version": "PostgreSQL 16.1"}, {"port": 22, "service": "ssh", "version": "OpenSSH 9.3"}],
                 "server", "high", "DBA Team", "DC-East Rack B2", "2025-02-01"),
    NetworkAsset("asset-005", "mail-server", "10.0.1.30", "Windows Server 2022",
                 [{"port": 25, "service": "smtp", "version": "Exchange 2019"}, {"port": 443, "service": "https", "version": "Exchange OWA"}, {"port": 587, "service": "submission", "version": "Exchange 2019"}, {"port": 993, "service": "imaps", "version": "Exchange 2019"}],
                 "server", "high", "Messaging Team", "DC-East Rack C1", "2025-01-28"),
    NetworkAsset("asset-006", "dns-primary", "10.0.1.40", "Ubuntu 22.04 LTS",
                 [{"port": 53, "service": "dns", "version": "BIND 9.18.24"}],
                 "server", "critical", "NetOps Team", "DC-East Rack D1", "2025-02-01"),
    NetworkAsset("asset-007", "ad-dc-01", "10.0.1.50", "Windows Server 2022",
                 [{"port": 389, "service": "ldap", "version": "AD DS"}, {"port": 636, "service": "ldaps", "version": "AD DS"}, {"port": 88, "service": "kerberos", "version": "AD DS"}, {"port": 445, "service": "smb", "version": "Windows SMB"}, {"port": 3389, "service": "rdp", "version": "RDP 10.0"}],
                 "server", "critical", "Identity Team", "DC-East Rack E1", "2025-01-30"),
    NetworkAsset("asset-008", "fw-perimeter", "10.0.1.1", "PAN-OS 11.1",
                 [{"port": 443, "service": "management", "version": "PAN-OS WebUI"}],
                 "network_device", "critical", "NetSec Team", "DC-East MDF", "2025-02-01"),
    NetworkAsset("asset-009", "sw-core-01", "10.0.1.2", "Cisco IOS-XE 17.12",
                 [{"port": 22, "service": "ssh", "version": "Cisco SSH"}, {"port": 443, "service": "https", "version": "Cisco WebUI"}],
                 "network_device", "high", "NetOps Team", "DC-East MDF", "2025-01-29"),
    NetworkAsset("asset-010", "vpn-gateway", "10.0.1.3", "FortiOS 7.4.3",
                 [{"port": 443, "service": "ssl-vpn", "version": "FortiGate SSL-VPN"}, {"port": 10443, "service": "admin", "version": "FortiGate Admin"}],
                 "network_device", "high", "NetSec Team", "DC-East MDF", "2025-02-01"),
    NetworkAsset("asset-011", "ws-eng-01", "10.0.1.100", "Windows 11 Pro",
                 [{"port": 3389, "service": "rdp", "version": "RDP 10.0"}, {"port": 445, "service": "smb", "version": "Windows SMB"}],
                 "workstation", "medium", "Engineering", "Office Floor 2", "2025-01-25"),
    NetworkAsset("asset-012", "ws-hr-01", "10.0.1.101", "Windows 11 Pro",
                 [{"port": 3389, "service": "rdp", "version": "RDP 10.0"}, {"port": 445, "service": "smb", "version": "Windows SMB"}],
                 "workstation", "medium", "Human Resources", "Office Floor 3", "2025-01-25"),
    NetworkAsset("asset-013", "iot-camera-01", "10.0.1.200", "Linux Embedded",
                 [{"port": 80, "service": "http", "version": "Hikvision WebUI"}, {"port": 554, "service": "rtsp", "version": "RTSP/1.0"}],
                 "iot", "low", "Facilities", "Building Entrance", "2025-01-15"),
    NetworkAsset("asset-014", "iot-hvac-01", "10.0.1.201", "RTOS",
                 [{"port": 502, "service": "modbus", "version": "Modbus TCP"}, {"port": 80, "service": "http", "version": "BACnet WebUI"}],
                 "iot", "low", "Facilities", "Server Room", "2025-01-15"),
    NetworkAsset("asset-015", "siem-server", "10.0.1.60", "Ubuntu 22.04 LTS",
                 [{"port": 443, "service": "https", "version": "Splunk 9.2"}, {"port": 8089, "service": "splunkd", "version": "Splunk 9.2"}, {"port": 514, "service": "syslog", "version": "rsyslog 8.2302"}],
                 "server", "high", "SecOps Team", "DC-East Rack F1", "2025-02-01"),
]


# ---------------------------------------------------------------------------
# Threat Actors (~10)
# ---------------------------------------------------------------------------

THREAT_ACTORS: Dict[str, ThreatActor] = {
    "PHANTOM_BEAR": ThreatActor(
        "PHANTOM_BEAR", ["APT28", "Fancy Bear", "Sofacy"], "Russia", "espionage",
        ["T1566.001", "T1059.001", "T1078", "T1027", "T1071.001", "T1005"],
        ["192.0.2.100", "192.0.2.102", "evil-payload.example.com"],
        ["government", "defense", "aerospace", "energy"],
        "Russian state-sponsored threat group known for intelligence gathering operations targeting Western governments and defense organizations",
    ),
    "SILENT_PANDA": ThreatActor(
        "SILENT_PANDA", ["APT41", "Winnti"], "China", "espionage",
        ["T1190", "T1059.003", "T1003.001", "T1105", "T1048.003", "T1569.002"],
        ["198.51.100.11", "cdn-static.example.com"],
        ["technology", "healthcare", "telecommunications", "gaming"],
        "Chinese state-affiliated threat group conducting both espionage and financially-motivated intrusions across multiple sectors",
    ),
    "SHADOW_SPIDER": ThreatActor(
        "SHADOW_SPIDER", ["FIN7", "Carbanak"], "Russia", "financial",
        ["T1566.001", "T1059.005", "T1055", "T1041", "T1486", "T1490"],
        ["203.0.113.50", "storage-sync.invalid", _sha256("lockbit3_ransom_003")],
        ["retail", "hospitality", "financial", "healthcare"],
        "Sophisticated cybercriminal group specializing in ransomware deployment and data theft for extortion, linked to multiple high-profile breaches",
    ),
    "CRIMSON_TEMPEST": ThreatActor(
        "CRIMSON_TEMPEST", ["Lazarus", "Hidden Cobra"], "North Korea", "financial",
        ["T1189", "T1204.002", "T1027.002", "T1560.001", "T1071.001", "T1486"],
        ["198.51.100.10", "update-service.test", _sha256("emotet_sample_001")],
        ["financial", "cryptocurrency", "defense", "media"],
        "North Korean state-sponsored group conducting operations for revenue generation and intelligence collection, known for destructive attacks",
    ),
    "VOLT_TYPHOON": ThreatActor(
        "VOLT_TYPHOON", ["Bronze Silhouette"], "China", "espionage",
        ["T1190", "T1133", "T1078", "T1218.011", "T1003.003", "T1083"],
        ["203.0.113.52", "vpn-gateway.example.com"],
        ["critical infrastructure", "communications", "energy", "water"],
        "Chinese state-sponsored group focused on pre-positioning in US critical infrastructure networks using living-off-the-land techniques",
    ),
    "SANDWORM": ThreatActor(
        "SANDWORM", ["Voodoo Bear", "IRIDIUM"], "Russia", "destruction",
        ["T1190", "T1059.001", "T1486", "T1561.002", "T1498", "T1529"],
        ["192.0.2.101", "api-gateway.example.com"],
        ["energy", "government", "critical infrastructure", "media"],
        "Russian military intelligence unit conducting destructive cyber operations and espionage, responsible for NotPetya and Olympic Destroyer attacks",
    ),
    "SCATTERED_SPIDER": ThreatActor(
        "SCATTERED_SPIDER", ["UNC3944", "Octo Tempest"], "Mixed", "financial",
        ["T1566.004", "T1621", "T1078", "T1136.003", "T1098", "T1486"],
        ["203.0.113.51", "login-verify.invalid"],
        ["technology", "telecommunications", "hospitality", "gaming"],
        "English-speaking cybercriminal group specializing in social engineering, SIM swapping, and MFA fatigue attacks against large enterprises",
    ),
    "DARK_BASIN": ThreatActor(
        "DARK_BASIN", ["Mercenary.Hacktivist"], "India", "hacktivism",
        ["T1566.001", "T1583.001", "T1114.003", "T1530", "T1567"],
        ["mail-auth.invalid", "secure-update.test"],
        ["legal", "advocacy", "finance", "energy"],
        "Hack-for-hire group conducting phishing and espionage campaigns on behalf of corporate clients targeting advocacy groups and journalists",
    ),
    "LOCKBIT_GANG": ThreatActor(
        "LOCKBIT_GANG", ["LockBit 3.0", "LockBit Black"], "Russia", "financial",
        ["T1190", "T1059.001", "T1486", "T1490", "T1021.002", "T1567.002"],
        ["203.0.113.50", "storage-sync.invalid", _sha256("lockbit3_ransom_003")],
        ["all sectors"],
        "Prolific ransomware-as-a-service operation responsible for thousands of attacks worldwide, known for triple extortion tactics and affiliate model",
    ),
    "ALPHV_BLACKCAT": ThreatActor(
        "ALPHV_BLACKCAT", ["BlackCat", "Noberus"], "Russia", "financial",
        ["T1190", "T1059.003", "T1486", "T1567.002", "T1078", "T1548.002"],
        [_sha256("blackcat_010"), "crypto-pool.test"],
        ["healthcare", "financial", "government", "critical infrastructure"],
        "Ransomware group operating cross-platform Rust-based ransomware with sophisticated evasion and an aggressive data leak site",
    ),
}


# ---------------------------------------------------------------------------
# Common Services (port -> info)
# ---------------------------------------------------------------------------

COMMON_SERVICES: Dict[int, Dict[str, Any]] = {
    21: {"service": "ftp", "description": "File Transfer Protocol", "risk": "high", "known_vulns": ["Anonymous login", "Clear-text credentials", "Bounce attacks"]},
    22: {"service": "ssh", "description": "Secure Shell", "risk": "medium", "known_vulns": ["Brute force", "Key-based bypass", "CVE-2024-6387 regreSSHion"]},
    23: {"service": "telnet", "description": "Telnet", "risk": "critical", "known_vulns": ["Clear-text protocol", "No encryption", "Credential sniffing"]},
    25: {"service": "smtp", "description": "Simple Mail Transfer Protocol", "risk": "medium", "known_vulns": ["Open relay", "SPF/DKIM bypass", "Email spoofing"]},
    53: {"service": "dns", "description": "Domain Name System", "risk": "medium", "known_vulns": ["DNS amplification", "Cache poisoning", "Zone transfer"]},
    80: {"service": "http", "description": "HTTP Web Server", "risk": "medium", "known_vulns": ["XSS", "SQL injection", "Directory traversal", "CSRF"]},
    88: {"service": "kerberos", "description": "Kerberos Authentication", "risk": "high", "known_vulns": ["Kerberoasting", "AS-REP roasting", "Golden ticket"]},
    110: {"service": "pop3", "description": "Post Office Protocol v3", "risk": "high", "known_vulns": ["Clear-text authentication", "Buffer overflow"]},
    135: {"service": "msrpc", "description": "Microsoft RPC", "risk": "high", "known_vulns": ["Remote code execution", "Information disclosure"]},
    139: {"service": "netbios-ssn", "description": "NetBIOS Session", "risk": "high", "known_vulns": ["Null sessions", "Share enumeration"]},
    143: {"service": "imap", "description": "Internet Message Access Protocol", "risk": "medium", "known_vulns": ["Clear-text auth", "Buffer overflow"]},
    389: {"service": "ldap", "description": "LDAP Directory Service", "risk": "high", "known_vulns": ["Anonymous bind", "LDAP injection", "Clear-text credentials"]},
    443: {"service": "https", "description": "HTTPS Web Server", "risk": "low", "known_vulns": ["SSL/TLS misconfiguration", "Certificate issues", "Web app vulns"]},
    445: {"service": "smb", "description": "Server Message Block", "risk": "high", "known_vulns": ["EternalBlue", "Relay attacks", "Credential capture"]},
    502: {"service": "modbus", "description": "Modbus Industrial Protocol", "risk": "critical", "known_vulns": ["No authentication", "No encryption", "Command injection"]},
    554: {"service": "rtsp", "description": "Real Time Streaming Protocol", "risk": "medium", "known_vulns": ["Buffer overflow", "Authentication bypass", "Information disclosure"]},
    587: {"service": "submission", "description": "Mail Submission", "risk": "low", "known_vulns": ["Brute force", "Relay misconfiguration"]},
    636: {"service": "ldaps", "description": "LDAP over SSL", "risk": "low", "known_vulns": ["Certificate validation", "LDAP injection"]},
    993: {"service": "imaps", "description": "IMAP over SSL", "risk": "low", "known_vulns": ["Certificate validation", "Brute force"]},
    1433: {"service": "mssql", "description": "Microsoft SQL Server", "risk": "high", "known_vulns": ["SQL injection", "Weak SA password", "xp_cmdshell"]},
    3306: {"service": "mysql", "description": "MySQL Database", "risk": "high", "known_vulns": ["SQL injection", "Weak root password", "UDF exploitation"]},
    3389: {"service": "rdp", "description": "Remote Desktop Protocol", "risk": "high", "known_vulns": ["BlueKeep", "Brute force", "NLA bypass"]},
    5432: {"service": "postgresql", "description": "PostgreSQL Database", "risk": "medium", "known_vulns": ["SQL injection", "Weak auth", "Extension exploitation"]},
    8080: {"service": "http-proxy", "description": "HTTP Proxy / Alt HTTP", "risk": "medium", "known_vulns": ["Open proxy", "Web application vulnerabilities"]},
    8089: {"service": "splunkd", "description": "Splunk Management", "risk": "medium", "known_vulns": ["Default credentials", "API abuse"]},
    8443: {"service": "https-alt", "description": "Alternative HTTPS", "risk": "medium", "known_vulns": ["Management interface exposure", "Default credentials"]},
    10443: {"service": "fortinet-admin", "description": "Fortinet Admin Portal", "risk": "high", "known_vulns": ["CVE-2024-47575", "Authentication bypass"]},
    27017: {"service": "mongodb", "description": "MongoDB NoSQL Database", "risk": "high", "known_vulns": ["No authentication default", "Injection", "Data exposure"]},
}


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------

def get_cve(cve_id: str) -> Optional[CVEEntry]:
    """Look up a CVE by its ID."""
    return CVE_DATABASE.get(cve_id.upper())


def search_cves(keyword: str) -> List[CVEEntry]:
    """Search CVEs by keyword in description, product, or vendor."""
    kw = keyword.lower()
    return [
        c for c in CVE_DATABASE.values()
        if kw in c.description.lower() or kw in c.affected_product.lower() or kw in c.vendor.lower()
    ]


def get_cves_by_severity(severity: str) -> List[CVEEntry]:
    """Get all CVEs of a given severity level."""
    sev = severity.upper()
    return [c for c in CVE_DATABASE.values() if c.severity == sev]


def get_iocs_by_type(ioc_type: str) -> List[IOCEntry]:
    """Get IOCs filtered by type (ip, domain, hash, url, email)."""
    t = ioc_type.lower()
    return [i for i in IOC_DATABASE if i.ioc_type == t]


def get_iocs_by_threat(threat_type: str) -> List[IOCEntry]:
    """Get IOCs filtered by threat type (c2, malware, phishing, etc.)."""
    t = threat_type.lower()
    return [i for i in IOC_DATABASE if i.threat_type == t]


def get_controls_by_framework(framework: str) -> List[ComplianceControl]:
    """Get controls for a given framework name."""
    fw = framework.lower()
    if "nist" in fw or "csf" in fw:
        return list(NIST_CSF_CONTROLS.values())
    elif "iso" in fw or "27001" in fw:
        return list(ISO_27001_CONTROLS.values())
    elif "cmmc" in fw:
        return list(CMMC_CONTROLS.values())
    all_controls: List[ComplianceControl] = []
    all_controls.extend(NIST_CSF_CONTROLS.values())
    all_controls.extend(ISO_27001_CONTROLS.values())
    all_controls.extend(CMMC_CONTROLS.values())
    return [c for c in all_controls if fw in c.framework.lower()]


def get_control_by_id(control_id: str) -> Optional[ComplianceControl]:
    """Look up a control by its ID across all frameworks."""
    cid = control_id.upper()
    for db in (NIST_CSF_CONTROLS, ISO_27001_CONTROLS, CMMC_CONTROLS):
        if cid in db:
            return db[cid]
    return None


def get_sample_network() -> List[NetworkAsset]:
    """Return the full simulated network asset list."""
    return list(SAMPLE_NETWORK)


def get_asset_by_id(asset_id: str) -> Optional[NetworkAsset]:
    """Look up a network asset by its ID."""
    for asset in SAMPLE_NETWORK:
        if asset.asset_id == asset_id:
            return asset
    return None


def get_asset_by_ip(ip_address: str) -> Optional[NetworkAsset]:
    """Look up a network asset by IP address."""
    for asset in SAMPLE_NETWORK:
        if asset.ip_address == ip_address:
            return asset
    return None


def simulate_port_scan(target_ip: str) -> List[PortScanResult]:
    """Simulate a port scan against a target IP.

    If the IP matches a known asset in SAMPLE_NETWORK, return that asset's
    actual services as open ports. For unknown IPs, return a deterministic
    but realistic subset of common ports.
    """
    asset = get_asset_by_ip(target_ip)
    if asset:
        results = []
        for svc in asset.services:
            results.append(PortScanResult(
                port=svc["port"], state="open",
                service=svc["service"], version=svc.get("version", ""),
                protocol="tcp",
            ))
        return results

    # Deterministic pseudo-random for unknown IPs
    rng = random.Random(target_ip)
    common_ports = [22, 80, 443, 8080, 3389]
    num_open = rng.randint(1, 3)
    chosen = rng.sample(common_ports, min(num_open, len(common_ports)))
    results = []
    for port in sorted(chosen):
        svc_info = COMMON_SERVICES.get(port, {})
        results.append(PortScanResult(
            port=port, state="open",
            service=svc_info.get("service", "unknown"),
            version="", protocol="tcp",
        ))
    return results


def get_threat_actor(name: str) -> Optional[ThreatActor]:
    """Look up a threat actor by name or alias."""
    upper = name.upper().replace(" ", "_")
    if upper in THREAT_ACTORS:
        return THREAT_ACTORS[upper]
    for actor in THREAT_ACTORS.values():
        if name.lower() in [a.lower() for a in actor.aliases]:
            return actor
    return None


def get_all_threat_actors() -> List[ThreatActor]:
    """Return all threat actor profiles."""
    return list(THREAT_ACTORS.values())


def correlate_iocs_with_findings(findings: List[Dict]) -> List[Dict]:
    """Correlate scan findings with known IOCs.

    Each finding should have keys like 'ip', 'domain', 'hash', or 'port'.
    Returns enriched findings with matching IOC data.
    """
    enriched = []
    ioc_lookup: Dict[str, List[IOCEntry]] = {}
    for ioc in IOC_DATABASE:
        ioc_lookup.setdefault(ioc.value, []).append(ioc)

    for finding in findings:
        matches = []
        for key in ("ip", "domain", "hash", "url", "email"):
            val = finding.get(key, "")
            if val and val in ioc_lookup:
                for ioc in ioc_lookup[val]:
                    matches.append(ioc.to_dict())
        enriched.append({
            **finding,
            "ioc_matches": matches,
            "threat_correlated": len(matches) > 0,
        })
    return enriched


def get_framework_summary() -> Dict[str, Dict[str, Any]]:
    """Return a summary of all compliance frameworks and control counts."""
    return {
        "NIST CSF 2.0": {
            "total_controls": len(NIST_CSF_CONTROLS),
            "categories": list(set(c.category for c in NIST_CSF_CONTROLS.values())),
        },
        "ISO 27001:2022": {
            "total_controls": len(ISO_27001_CONTROLS),
            "categories": list(set(c.category for c in ISO_27001_CONTROLS.values())),
        },
        "CMMC Level 2": {
            "total_controls": len(CMMC_CONTROLS),
            "categories": list(set(c.category for c in CMMC_CONTROLS.values())),
        },
    }


def get_cve_stats() -> Dict[str, Any]:
    """Return statistics about the CVE database."""
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    vendors: Dict[str, int] = {}
    for cve in CVE_DATABASE.values():
        sev_counts[cve.severity] = sev_counts.get(cve.severity, 0) + 1
        vendors[cve.vendor] = vendors.get(cve.vendor, 0) + 1
    return {
        "total_cves": len(CVE_DATABASE),
        "by_severity": sev_counts,
        "top_vendors": sorted(vendors.items(), key=lambda x: x[1], reverse=True)[:10],
        "avg_cvss": round(sum(c.cvss_score for c in CVE_DATABASE.values()) / len(CVE_DATABASE), 1),
    }


# ---------------------------------------------------------------------------
# Self-test / demo
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 60)
    print("SecureMesh — Security Data Layer Self-Test")
    print("=" * 60)
    print()

    # CVE stats
    stats = get_cve_stats()
    print(f"CVE Database: {stats['total_cves']} entries")
    print(f"  By severity: {stats['by_severity']}")
    print(f"  Avg CVSS: {stats['avg_cvss']}")
    print(f"  Top vendors: {[v[0] for v in stats['top_vendors'][:5]]}")
    print()

    # CVE lookup
    cve = get_cve("CVE-2024-3400")
    if cve:
        print(f"CVE Lookup: {cve.cve_id} ({cve.severity}, CVSS {cve.cvss_score})")
        print(f"  {cve.description[:80]}...")
    print()

    # CVE search
    results = search_cves("fortinet")
    print(f"CVE Search 'fortinet': {len(results)} results")
    for r in results:
        print(f"  {r.cve_id} ({r.severity}) - {r.affected_product}")
    print()

    # IOC stats
    print(f"IOC Database: {len(IOC_DATABASE)} entries")
    for ioc_type in ("ip", "domain", "hash", "url", "email"):
        count = len(get_iocs_by_type(ioc_type))
        print(f"  {ioc_type}: {count}")
    print()

    # Framework summary
    fw = get_framework_summary()
    for name, info in fw.items():
        print(f"{name}: {info['total_controls']} controls")
        print(f"  Categories: {info['categories']}")
    print()

    # Network assets
    print(f"Sample Network: {len(SAMPLE_NETWORK)} assets")
    for asset in SAMPLE_NETWORK[:5]:
        ports = [s["port"] for s in asset.services]
        print(f"  {asset.hostname} ({asset.ip_address}) - {asset.asset_type} [{asset.criticality}] ports={ports}")
    print(f"  ... and {len(SAMPLE_NETWORK) - 5} more")
    print()

    # Port scan simulation
    print("Port Scan Simulation:")
    for ip in ["10.0.1.10", "10.0.1.50", "10.0.1.99"]:
        results = simulate_port_scan(ip)
        ports = [(r.port, r.service) for r in results]
        print(f"  {ip}: {ports}")
    print()

    # Threat actors
    print(f"Threat Actors: {len(THREAT_ACTORS)} profiles")
    for name, actor in THREAT_ACTORS.items():
        print(f"  {name} ({actor.origin}, {actor.motivation}) - {len(actor.ttps)} TTPs")
    print()

    # IOC correlation
    findings = [{"ip": "192.0.2.100"}, {"domain": "evil-payload.example.com"}, {"ip": "10.0.1.10"}]
    correlated = correlate_iocs_with_findings(findings)
    print("IOC Correlation:")
    for c in correlated:
        ip_or_domain = c.get("ip", c.get("domain", "?"))
        print(f"  {ip_or_domain}: correlated={c['threat_correlated']}, matches={len(c['ioc_matches'])}")
    print()

    print("Common Services: {} entries".format(len(COMMON_SERVICES)))
    print()
    print("=" * 60)
    print("Self-test complete. All data layers operational.")
    print("=" * 60)
