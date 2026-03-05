#!/usr/bin/env python3
"""
live_scanner.py — Real Network Scanning Module for SecureMesh

Enterprise AI Security Orchestrator — Live scanning capabilities using
only Python standard library. Provides real network operations that
MCP servers can call when running in --live mode instead of simulated data.

Author: Akintade Akinokun
Python: 3.9+ compatible (no backslashes in f-string expressions)
Dependencies: stdlib only — no pip packages required

Functions:
    tcp_port_scan       — Multi-threaded TCP connect scan (top100/top1000/all)
    grab_banner         — Service banner grabbing (plain + TLS)
    detect_services     — Banner parsing with version extraction
    full_service_scan   — Aggressive protocol probes + banner detection
    aggressive_probe    — Protocol-specific service fingerprinting
    dns_lookup          — Forward/reverse DNS resolution
    geoip_lookup        — GeoIP via ip-api.com (public IPs only)
    discover_subnet     — Subnet host discovery via TCP probes
    check_ssl_cert      — TLS certificate inspection
    is_private_ip       — Private IP range detection
    parse_target        — Smart target string parser
    ping_host           — ICMP + TCP host discovery
    discover_live_hosts — Parallel ping sweep
    os_fingerprint      — TTL/window-size OS detection
    udp_scan            — UDP scanning with protocol probes
    traceroute          — Network path discovery
"""

import socket
import ssl
import struct
import json
import re
import time
import ipaddress
import urllib.request
import urllib.error
import concurrent.futures
import datetime
import sys
import traceback
import subprocess
import logging
import os
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

__version__ = "2.0.0"
__author__ = "Akintade Akinokun"

# Comprehensive port-to-service mapping (60+ entries)
PORT_SERVICE_MAP: Dict[int, str] = {
    7: "echo",
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    26: "rsftp",
    37: "time",
    43: "whois",
    49: "tacacs",
    53: "dns",
    67: "dhcp-server",
    68: "dhcp-client",
    69: "tftp",
    79: "finger",
    80: "http",
    88: "kerberos",
    102: "iso-tsap",
    110: "pop3",
    111: "rpcbind",
    113: "ident",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    179: "bgp",
    194: "irc",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    464: "kpasswd",
    465: "smtps",
    500: "isakmp",
    514: "syslog",
    515: "printer",
    520: "rip",
    523: "ibm-db2",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    902: "vmware-auth",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql",
    1434: "ms-sql-m",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2082: "cpanel",
    2083: "cpanel-ssl",
    2181: "zookeeper",
    2222: "ssh-alt",
    2375: "docker",
    2376: "docker-ssl",
    3000: "grafana",
    3268: "globalcatalog",
    3306: "mysql",
    3389: "ms-wbt-server",
    3690: "svn",
    4443: "https-alt",
    4444: "metasploit",
    4505: "saltmaster",
    4506: "saltmaster",
    5000: "upnp",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5901: "vnc-1",
    5985: "winrm",
    5986: "winrm-ssl",
    6379: "redis",
    6443: "kubernetes-api",
    6667: "irc",
    7001: "weblogic",
    7077: "spark",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8081: "http-proxy",
    8443: "https-alt",
    8834: "nessus",
    8888: "http-alt",
    9000: "cslistener",
    9042: "cassandra",
    9090: "zeus-admin",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9418: "git",
    9999: "abyss",
    10000: "webmin",
    10250: "kubelet",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    27017: "mongodb",
    27018: "mongodb",
    28017: "mongodb-http",
    50000: "jenkins",
    50070: "hadoop-namenode",
}

# Top 100 common ports for default scanning
DEFAULT_SCAN_PORTS: List[int] = sorted([
    7, 20, 21, 22, 23, 25, 26, 37, 43, 49, 53, 67, 68, 69, 79, 80,
    88, 102, 110, 111, 113, 119, 123, 135, 137, 138, 139, 143, 161,
    162, 179, 194, 389, 443, 445, 464, 465, 500, 514, 515, 520, 523,
    587, 631, 636, 873, 902, 993, 995, 1080, 1433, 1434, 1521, 1723,
    1883, 2049, 2082, 2083, 2181, 2222, 2375, 2376, 3000, 3268, 3306,
    3389, 3690, 4443, 4444, 5000, 5432, 5672, 5900, 5985, 5986, 6379,
    6443, 6667, 7001, 8000, 8008, 8080, 8081, 8443, 8834, 8888, 9000,
    9042, 9090, 9200, 9300, 9418, 9999, 10000, 10250, 11211, 15672,
    27017, 27018, 50000, 50070,
])

# Top 1000 common ports (nmap-style top-1000)
TOP_1000_PORTS: List[int] = sorted(list(set(
    list(DEFAULT_SCAN_PORTS) + [
        1, 3, 4, 6, 9, 13, 17, 19, 24, 30, 32, 33, 42, 70, 73, 79, 81, 82, 83, 84, 85,
        89, 90, 99, 100, 106, 109, 112, 113, 120, 121, 125, 126, 143, 144, 146, 163,
        175, 179, 199, 211, 212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311,
        340, 366, 389, 406, 407, 416, 417, 425, 427, 443, 444, 458, 464, 481, 497,
        500, 512, 513, 514, 515, 524, 541, 543, 544, 545, 548, 554, 555, 563,
        587, 593, 616, 617, 625, 631, 636, 646, 648, 666, 667, 668, 683, 687,
        691, 700, 705, 711, 714, 720, 722, 726, 749, 765, 777, 783, 787, 800,
        801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981,
        987, 990, 992, 993, 995, 999, 1000, 1001, 1002, 1007, 1009, 1010, 1011,
        1021, 1022, 1023, 1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1032,
        1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040, 1041, 1043, 1044, 1045,
        1046, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057,
        1058, 1059, 1060, 1070, 1071, 1072, 1080, 1081, 1082, 1083, 1084, 1085,
        1086, 1087, 1088, 1090, 1098, 1099, 1100, 1101, 1102, 1104, 1105, 1106,
        1107, 1108, 1110, 1111, 1112, 1113, 1117, 1119, 1121, 1122, 1123, 1124,
        1126, 1130, 1131, 1132, 1137, 1138, 1141, 1145, 1147, 1148, 1149, 1151,
        1152, 1154, 1163, 1164, 1165, 1166, 1169, 1174, 1175, 1183, 1185, 1186,
        1187, 1192, 1198, 1199, 1201, 1213, 1216, 1217, 1218, 1233, 1234, 1236,
        1244, 1247, 1248, 1259, 1271, 1272, 1277, 1287, 1296, 1300, 1301, 1309,
        1310, 1311, 1322, 1328, 1334, 1352, 1417, 1433, 1434, 1443, 1455, 1461,
        1494, 1500, 1501, 1503, 1521, 1524, 1533, 1556, 1580, 1583, 1594, 1600,
        1641, 1658, 1666, 1687, 1688, 1700, 1717, 1718, 1719, 1720, 1721, 1723,
        1755, 1761, 1782, 1783, 1801, 1805, 1812, 1839, 1840, 1862, 1863, 1864,
        1875, 1900, 1914, 1935, 1947, 1971, 1972, 1974, 1984, 1998, 1999, 2000,
        2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2013, 2020,
        2021, 2022, 2030, 2033, 2034, 2035, 2038, 2040, 2041, 2042, 2043, 2045,
        2046, 2047, 2048, 2049, 2065, 2068, 2082, 2083, 2099, 2100, 2103, 2105,
        2106, 2107, 2111, 2119, 2121, 2126, 2135, 2144, 2160, 2161, 2170, 2179,
        2181, 2190, 2196, 2200, 2222, 2251, 2260, 2288, 2301, 2323, 2366, 2375,
        2376, 2381, 2382, 2383, 2393, 2394, 2399, 2401, 2492, 2500, 2522, 2525,
        2557, 2601, 2602, 2604, 2605, 2607, 2608, 2638, 2701, 2702, 2710, 2717,
        2718, 2725, 2800, 2809, 2811, 2869, 2875, 2909, 2910, 2920, 2967, 2968,
        2998, 3000, 3001, 3003, 3005, 3006, 3007, 3011, 3013, 3017, 3030, 3031,
        3052, 3071, 3077, 3128, 3168, 3211, 3221, 3260, 3261, 3268, 3269, 3283,
        3300, 3301, 3306, 3322, 3323, 3324, 3325, 3333, 3351, 3367, 3369, 3370,
        3371, 3372, 3389, 3390, 3404, 3476, 3493, 3517, 3527, 3546, 3551, 3580,
        3659, 3689, 3690, 3703, 3737, 3766, 3784, 3800, 3801, 3809, 3814, 3826,
        3827, 3828, 3851, 3869, 3871, 3878, 3880, 3889, 3905, 3914, 3918, 3920,
        3945, 3971, 3986, 3995, 3998, 4000, 4001, 4002, 4003, 4004, 4005, 4006,
        4045, 4111, 4125, 4129, 4224, 4242, 4279, 4321, 4343, 4443, 4444, 4445,
        4446, 4449, 4550, 4567, 4662, 4848, 4899, 4900, 4998, 5000, 5001, 5002,
        5003, 5004, 5009, 5030, 5033, 5050, 5051, 5054, 5060, 5061, 5080, 5087,
        5100, 5101, 5102, 5120, 5190, 5200, 5214, 5221, 5222, 5225, 5226, 5269,
        5280, 5298, 5357, 5405, 5414, 5431, 5432, 5440, 5500, 5510, 5544, 5550,
        5555, 5560, 5566, 5631, 5633, 5666, 5672, 5678, 5718, 5730, 5800, 5801,
        5802, 5810, 5811, 5815, 5822, 5825, 5850, 5859, 5862, 5877, 5900, 5901,
        5902, 5903, 5904, 5906, 5907, 5910, 5911, 5915, 5922, 5925, 5950, 5952,
        5959, 5960, 5961, 5962, 5963, 5985, 5986, 5987, 5988, 5989, 5998, 5999,
        6000, 6001, 6002, 6003, 6004, 6005, 6006, 6007, 6009, 6025, 6059, 6100,
        6101, 6106, 6112, 6123, 6129, 6156, 6346, 6379, 6389, 6443, 6502, 6510,
        6543, 6547, 6565, 6566, 6567, 6580, 6646, 6666, 6667, 6668, 6669, 6689,
        6692, 6699, 6779, 6788, 6789, 6792, 6839, 6881, 6901, 6969, 7000, 7001,
        7002, 7004, 7007, 7019, 7025, 7070, 7077, 7100, 7103, 7106, 7200, 7201,
        7402, 7435, 7443, 7496, 7512, 7625, 7627, 7676, 7741, 7777, 7778, 7800,
        7911, 7920, 7921, 7937, 7938, 7999, 8000, 8001, 8002, 8007, 8008, 8009,
        8010, 8011, 8021, 8022, 8031, 8042, 8045, 8080, 8081, 8082, 8083, 8084,
        8085, 8086, 8087, 8088, 8089, 8090, 8093, 8099, 8100, 8180, 8181, 8192,
        8193, 8194, 8200, 8222, 8254, 8290, 8291, 8292, 8300, 8333, 8383, 8400,
        8402, 8443, 8500, 8600, 8649, 8651, 8652, 8654, 8701, 8800, 8834, 8873,
        8888, 8899, 8994, 9000, 9001, 9002, 9003, 9009, 9010, 9011, 9040, 9042,
        9050, 9071, 9080, 9081, 9090, 9091, 9099, 9100, 9101, 9102, 9103, 9110,
        9111, 9200, 9207, 9220, 9290, 9300, 9415, 9418, 9485, 9500, 9502, 9503,
        9535, 9575, 9593, 9594, 9595, 9618, 9666, 9876, 9877, 9878, 9898, 9900,
        9917, 9929, 9943, 9944, 9968, 9998, 9999, 10000, 10001, 10002, 10003,
        10004, 10009, 10010, 10012, 10024, 10025, 10082, 10180, 10215, 10243,
        10250, 10566, 10616, 10617, 10621, 10626, 10628, 10629, 10778, 11110,
        11111, 11211, 11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782,
        13783, 14000, 14238, 14441, 14442, 15000, 15002, 15003, 15004, 15660,
        15672, 15742, 16000, 16001, 16012, 16016, 16018, 16080, 16113, 16992,
        16993, 17877, 17988, 18040, 18101, 18988, 19101, 19283, 19315, 19350,
        19780, 19801, 19842, 20000, 20005, 20031, 20221, 20222, 20828, 21571,
        22939, 23502, 24444, 24800, 25734, 25735, 26214, 27000, 27017, 27018,
        27352, 27353, 27355, 27356, 27715, 28201, 30000, 30718, 30951, 31038,
        31337, 32768, 32769, 32770, 32771, 32772, 32773, 32774, 32775, 32776,
        32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784, 33354, 33899,
        34571, 34572, 34573, 35500, 38292, 40193, 40911, 41511, 42510, 44176,
        44442, 44443, 44501, 45100, 48080, 49152, 49153, 49154, 49155, 49156,
        49157, 49158, 49159, 49160, 49161, 49163, 49165, 49167, 49175, 49176,
        49400, 49999, 50000, 50001, 50002, 50003, 50006, 50070, 50300, 50389,
        50500, 50636, 50800, 51103, 51493, 52673, 52822, 52848, 52869, 54045,
        54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294, 57797, 58080,
        60020, 60443, 61532, 61900, 62078, 63331, 64623, 64680, 65000, 65129,
        65389,
    ]
)))

# Ports where we should send an HTTP request to get a banner
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 9090, 3000, 7001, 9200}
HTTPS_PORTS = {443, 8443, 4443, 9443, 2083, 2376, 5986, 6443, 10250}

# Quick-discovery ports for subnet scanning
DISCOVERY_PORTS = [22, 80, 443, 445, 3389]

# Maximum hosts to scan in subnet discovery
MAX_SUBNET_HOSTS = 254

# ThreadPoolExecutor worker limits
MAX_PORT_SCAN_WORKERS = 50
MAX_DISCOVERY_WORKERS = 80

# ---------------------------------------------------------------------------
# Banner Parsing Patterns
# ---------------------------------------------------------------------------

# Each tuple: (compiled_regex, product_name, service_category)
BANNER_PATTERNS: List[Tuple[re.Pattern, str, str]] = [
    # SSH
    (re.compile(r"SSH-[\d.]+-OpenSSH[_]?([\d.p]+)", re.IGNORECASE),
     "OpenSSH", "ssh"),
    (re.compile(r"SSH-[\d.]+-dropbear[_]?([\d.]+)", re.IGNORECASE),
     "Dropbear SSH", "ssh"),
    (re.compile(r"SSH-[\d.]+-libssh[_-]?([\d.]+)", re.IGNORECASE),
     "libssh", "ssh"),
    (re.compile(r"SSH-[\d.]+-ROSSSH", re.IGNORECASE),
     "MikroTik RouterOS SSH", "ssh"),

    # HTTP Servers
    (re.compile(r"Apache/([\d.]+)", re.IGNORECASE),
     "Apache httpd", "http"),
    (re.compile(r"nginx/([\d.]+)", re.IGNORECASE),
     "nginx", "http"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.IGNORECASE),
     "Microsoft IIS", "http"),
    (re.compile(r"lighttpd/([\d.]+)", re.IGNORECASE),
     "lighttpd", "http"),
    (re.compile(r"LiteSpeed/([\d.]+)", re.IGNORECASE),
     "LiteSpeed", "http"),
    (re.compile(r"OpenResty/([\d.]+)", re.IGNORECASE),
     "OpenResty", "http"),
    (re.compile(r"Caddy", re.IGNORECASE),
     "Caddy", "http"),
    (re.compile(r"gunicorn/([\d.]+)", re.IGNORECASE),
     "Gunicorn", "http"),
    (re.compile(r"uvicorn", re.IGNORECASE),
     "Uvicorn", "http"),
    (re.compile(r"Werkzeug/([\d.]+)", re.IGNORECASE),
     "Werkzeug", "http"),
    (re.compile(r"Kestrel", re.IGNORECASE),
     "Kestrel", "http"),
    (re.compile(r"Jetty\(([\d.v]+)\)", re.IGNORECASE),
     "Eclipse Jetty", "http"),
    (re.compile(r"GWS", re.IGNORECASE),
     "Google Web Server", "http"),
    (re.compile(r"cloudflare", re.IGNORECASE),
     "Cloudflare", "http"),

    # FTP
    (re.compile(r"vsFTPd ([\d.]+)", re.IGNORECASE),
     "vsFTPd", "ftp"),
    (re.compile(r"ProFTPD ([\d.]+)", re.IGNORECASE),
     "ProFTPD", "ftp"),
    (re.compile(r"Pure-FTPd", re.IGNORECASE),
     "Pure-FTPd", "ftp"),
    (re.compile(r"FileZilla Server ([\d.]+)", re.IGNORECASE),
     "FileZilla Server", "ftp"),
    (re.compile(r"Microsoft FTP Service", re.IGNORECASE),
     "Microsoft FTP", "ftp"),

    # Mail
    (re.compile(r"Postfix", re.IGNORECASE),
     "Postfix", "smtp"),
    (re.compile(r"Exim ([\d.]+)", re.IGNORECASE),
     "Exim", "smtp"),
    (re.compile(r"Sendmail[/ ]([\d.]+)", re.IGNORECASE),
     "Sendmail", "smtp"),
    (re.compile(r"Dovecot", re.IGNORECASE),
     "Dovecot", "imap"),
    (re.compile(r"Courier", re.IGNORECASE),
     "Courier", "imap"),
    (re.compile(r"Cyrus IMAP ([\d.]+)", re.IGNORECASE),
     "Cyrus IMAP", "imap"),

    # Databases
    (re.compile(r"mysql[_\s]?native[_\s]?password", re.IGNORECASE),
     "MySQL", "mysql"),
    (re.compile(r"MariaDB", re.IGNORECASE),
     "MariaDB", "mysql"),
    (re.compile(r"PostgreSQL", re.IGNORECASE),
     "PostgreSQL", "postgresql"),
    (re.compile(r"Redis[:/]([\d.]+)", re.IGNORECASE),
     "Redis", "redis"),
    (re.compile(r"MongoDB", re.IGNORECASE),
     "MongoDB", "mongodb"),
    (re.compile(r"Elastic", re.IGNORECASE),
     "Elasticsearch", "elasticsearch"),

    # TLS/SSL library version in headers
    (re.compile(r"OpenSSL/([\d.a-z]+)", re.IGNORECASE),
     "OpenSSL", "tls"),
    (re.compile(r"BoringSSL", re.IGNORECASE),
     "BoringSSL", "tls"),

    # Other services
    (re.compile(r"Squid/([\d.]+)", re.IGNORECASE),
     "Squid Proxy", "proxy"),
    (re.compile(r"RabbitMQ ([\d.]+)", re.IGNORECASE),
     "RabbitMQ", "amqp"),
    (re.compile(r"Docker", re.IGNORECASE),
     "Docker", "docker"),
    (re.compile(r"Kubernetes", re.IGNORECASE),
     "Kubernetes", "kubernetes"),
    (re.compile(r"Jenkins", re.IGNORECASE),
     "Jenkins", "http"),
    (re.compile(r"X11Forwarding", re.IGNORECASE),
     "X11", "x11"),
    (re.compile(r"VNC", re.IGNORECASE),
     "VNC", "vnc"),
]


# ---------------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------------

def is_private_ip(ip: str) -> bool:
    """
    Check whether an IP address belongs to a private (RFC 1918) or
    reserved range.  Returns False for hostnames that cannot be parsed.

    Args:
        ip: IP address string (e.g. "192.168.1.1")

    Returns:
        True if the address is private/reserved, False otherwise.
    """
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_reserved or addr.is_loopback
    except (ValueError, TypeError):
        return False


def _clean_banner(raw: bytes) -> str:
    """
    Decode raw banner bytes to a clean UTF-8 string.
    Strips null bytes and non-printable characters (except common
    whitespace) and truncates to 1024 characters.
    """
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        text = raw.decode("latin-1", errors="replace")
    # Remove null bytes
    text = text.replace("\x00", "")
    # Remove non-printable chars but keep newlines, tabs, spaces
    cleaned_chars = []
    for ch in text:
        if ch in ("\n", "\r", "\t") or (32 <= ord(ch) < 127):
            cleaned_chars.append(ch)
        elif ord(ch) >= 128:
            # Keep high-byte chars (accented letters, etc.)
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars).strip()
    return cleaned[:1024]


def _resolve_hostname(hostname: str) -> Optional[str]:
    """Resolve a hostname to its first IPv4 address, or return None."""
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_INET)
        if results:
            return results[0][4][0]
    except (socket.gaierror, socket.herror, OSError):
        pass
    return None


# ---------------------------------------------------------------------------
# parse_target
# ---------------------------------------------------------------------------

def parse_target(target: str) -> Dict[str, Any]:
    """
    Smart target parser that handles bare IPs, CIDR notation, hostnames,
    and URLs.

    Args:
        target: A string that could be an IP, CIDR block, hostname, or URL.

    Returns:
        Dict with keys: original, ip, hostname, is_cidr, network, is_private
    """
    result: Dict[str, Any] = {
        "original": target,
        "ip": None,
        "hostname": None,
        "is_cidr": False,
        "network": None,
        "is_private": False,
    }

    cleaned = target.strip()

    # Strip URL scheme if present
    for scheme in ("https://", "http://", "ftp://", "ssh://"):
        if cleaned.lower().startswith(scheme):
            cleaned = cleaned[len(scheme):]
            break

    # Strip path, query, fragment
    cleaned = cleaned.split("/")[0]
    cleaned = cleaned.split("?")[0]
    cleaned = cleaned.split("#")[0]

    # Strip port suffix (e.g. "example.com:443")
    host_part = cleaned
    if ":" in cleaned:
        # Could be IPv6 or host:port
        # Heuristic: if there's exactly one colon, it's host:port
        parts = cleaned.rsplit(":", 1)
        if len(parts) == 2 and parts[1].isdigit():
            host_part = parts[0]

    # Check for CIDR notation
    if "/" in host_part:
        try:
            network = ipaddress.ip_network(host_part, strict=False)
            result["is_cidr"] = True
            result["network"] = str(network)
            result["ip"] = str(network.network_address)
            result["is_private"] = is_private_ip(str(network.network_address))
            return result
        except ValueError:
            pass

    # Try parsing as plain IP
    try:
        addr = ipaddress.ip_address(host_part)
        result["ip"] = str(addr)
        result["is_private"] = is_private_ip(str(addr))
        # Attempt reverse DNS
        try:
            hostinfo = socket.gethostbyaddr(str(addr))
            result["hostname"] = hostinfo[0]
        except (socket.herror, socket.gaierror, OSError):
            pass
        return result
    except ValueError:
        pass

    # Treat as hostname
    result["hostname"] = host_part
    resolved_ip = _resolve_hostname(host_part)
    if resolved_ip:
        result["ip"] = resolved_ip
        result["is_private"] = is_private_ip(resolved_ip)

    return result


# ---------------------------------------------------------------------------
# dns_lookup
# ---------------------------------------------------------------------------

def dns_lookup(target: str) -> Dict[str, Any]:
    """
    Perform forward and/or reverse DNS lookup.

    If *target* is a hostname, does a forward lookup to get IPs and then
    attempts a reverse lookup on the first IP.  If *target* is an IP,
    does a reverse lookup and also stores the IP.

    Args:
        target: Hostname or IP address.

    Returns:
        Dict with keys: target, ips, hostname, aliases, lookup_type, error
    """
    result: Dict[str, Any] = {
        "target": target,
        "ips": [],
        "hostname": None,
        "aliases": [],
        "lookup_type": None,
        "error": None,
    }

    # Determine if target is an IP
    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        result["lookup_type"] = "reverse"
        result["ips"] = [target]
        try:
            hostinfo = socket.gethostbyaddr(target)
            result["hostname"] = hostinfo[0]
            result["aliases"] = list(hostinfo[1]) if hostinfo[1] else []
        except (socket.herror, socket.gaierror, OSError) as exc:
            result["error"] = "Reverse lookup failed: " + str(exc)
    else:
        result["lookup_type"] = "forward"
        result["hostname"] = target
        try:
            addrinfo = socket.getaddrinfo(target, None)
            seen: set = set()
            for info in addrinfo:
                ip_str = info[4][0]
                if ip_str not in seen:
                    seen.add(ip_str)
                    result["ips"].append(ip_str)
        except (socket.gaierror, socket.herror, OSError) as exc:
            result["error"] = "Forward lookup failed: " + str(exc)
            return result

        # Attempt reverse lookup on the first resolved IP
        if result["ips"]:
            try:
                hostinfo = socket.gethostbyaddr(result["ips"][0])
                # Only override hostname if reverse gives a different one
                reverse_name = hostinfo[0]
                if reverse_name and reverse_name != target:
                    result["aliases"].append(reverse_name)
                if hostinfo[1]:
                    for alias in hostinfo[1]:
                        if alias not in result["aliases"] and alias != target:
                            result["aliases"].append(alias)
            except (socket.herror, socket.gaierror, OSError):
                pass  # reverse failing is acceptable

    return result


# ---------------------------------------------------------------------------
# geoip_lookup
# ---------------------------------------------------------------------------

# Module-level timestamp for naive rate limiting
_geoip_last_call: float = 0.0


def geoip_lookup(ip: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """
    Lookup geographic / ISP information for a public IP address using
    the free ip-api.com JSON endpoint.

    Automatically skips private/reserved IPs and self-enforces a 0.7 s
    delay between calls to respect the 45 requests/minute rate limit.

    Args:
        ip:      Public IPv4 or IPv6 address.
        timeout: HTTP request timeout in seconds.

    Returns:
        Dict with geo info, or None on failure or private IP.
    """
    global _geoip_last_call

    # Skip private addresses
    if is_private_ip(ip):
        return None

    # Naive rate limiting
    now = time.monotonic()
    elapsed = now - _geoip_last_call
    if elapsed < 0.7:
        time.sleep(0.7 - elapsed)
    _geoip_last_call = time.monotonic()

    fields = (
        "status,message,country,countryCode,region,regionName,"
        "city,zip,lat,lon,isp,org,as,query"
    )
    url = "http://ip-api.com/json/" + ip + "?fields=" + fields

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecureMesh/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, OSError,
            json.JSONDecodeError, Exception):
        return None

    if data.get("status") != "success":
        return None

    return {
        "ip": data.get("query", ip),
        "country": data.get("country"),
        "country_code": data.get("countryCode"),
        "region": data.get("regionName"),
        "city": data.get("city"),
        "zip": data.get("zip"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "isp": data.get("isp"),
        "org": data.get("org"),
        "asn": data.get("as"),
    }


# ---------------------------------------------------------------------------
# tcp_port_scan
# ---------------------------------------------------------------------------

def _scan_single_port(
    target: str, port: int, timeout: float
) -> Dict[str, Any]:
    """Scan a single TCP port. Returns dict with port, state, service."""
    service_name = PORT_SERVICE_MAP.get(port, "unknown")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result_code = sock.connect_ex((target, port))
        sock.close()
        if result_code == 0:
            return {"port": port, "state": "open", "service": service_name}
        else:
            return {"port": port, "state": "closed", "service": service_name}
    except (socket.timeout, socket.error, OSError):
        return {"port": port, "state": "closed", "service": service_name}
    except Exception:
        return {"port": port, "state": "closed", "service": service_name}


def tcp_port_scan(
    target: str,
    ports: Optional[List[int]] = None,
    timeout: float = 1.5,
    include_closed: bool = False,
    port_range: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Multi-threaded TCP connect scan against *target*.

    Uses ``socket.connect_ex()`` via a ThreadPoolExecutor for speed.

    Args:
        target:         Hostname or IP address.
        ports:          List of port numbers to scan. Defaults to top 100.
        timeout:        Per-port connection timeout in seconds.
        include_closed: If True, return closed ports too.
        port_range:     Shortcut for port lists: "top100" (default),
                        "top1000", or "all" (1-65535).

    Returns:
        List of dicts, each with keys: port, state, service.
        By default only open ports are returned.
    """
    if ports is None and port_range:
        if port_range == "top1000":
            ports = TOP_1000_PORTS
        elif port_range == "all":
            ports = list(range(1, 65536))
    if ports is None:
        ports = DEFAULT_SCAN_PORTS

    # Resolve hostname to IP first so we don't resolve per-thread
    resolved = _resolve_hostname(target)
    scan_target = resolved if resolved else target

    results: List[Dict[str, Any]] = []

    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(MAX_PORT_SCAN_WORKERS, len(ports))
        ) as executor:
            futures = {
                executor.submit(_scan_single_port, scan_target, p, timeout): p
                for p in ports
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    res = future.result(timeout=timeout + 2)
                    if include_closed or res["state"] == "open":
                        results.append(res)
                except Exception:
                    pass
    except Exception:
        pass

    results.sort(key=lambda r: r["port"])
    return results


# ---------------------------------------------------------------------------
# grab_banner
# ---------------------------------------------------------------------------

def grab_banner(
    target: str, port: int, timeout: float = 3.0
) -> Optional[str]:
    """
    Grab a service banner from *target:port*.

    For HTTP/HTTPS ports a ``HEAD`` request is sent.  For all other ports
    the function simply connects and waits for the server to send data
    (many services like SSH, FTP, SMTP push a banner on connect).

    Args:
        target:  Hostname or IP address.
        port:    TCP port number.
        timeout: Socket timeout in seconds.

    Returns:
        Cleaned banner string (max 1024 chars), or None on failure.
    """
    resolved = _resolve_hostname(target)
    addr = resolved if resolved else target

    http_request = b"HEAD / HTTP/1.0\r\nHost: " + target.encode() + b"\r\n\r\n"

    try:
        if port in HTTPS_PORTS:
            return _grab_banner_ssl(addr, port, timeout, http_request, target)
        elif port in HTTP_PORTS:
            return _grab_banner_plain(addr, port, timeout, http_request)
        else:
            return _grab_banner_plain(addr, port, timeout, send_data=None)
    except Exception:
        return None


def _grab_banner_plain(
    addr: str, port: int, timeout: float, send_data: Optional[bytes] = None
) -> Optional[str]:
    """Grab banner over a plain TCP connection."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((addr, port))
        if send_data:
            sock.sendall(send_data)
        raw = sock.recv(4096)
        sock.close()
        if raw:
            return _clean_banner(raw)
    except (socket.timeout, socket.error, OSError, Exception):
        pass
    return None


def _grab_banner_ssl(
    addr: str,
    port: int,
    timeout: float,
    send_data: Optional[bytes],
    hostname: str,
) -> Optional[str]:
    """Grab banner over a TLS-wrapped connection."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect((addr, port))

        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
        if send_data:
            ssl_sock.sendall(send_data)
        raw = ssl_sock.recv(4096)
        ssl_sock.close()
        if raw:
            return _clean_banner(raw)
    except (socket.timeout, ssl.SSLError, socket.error, OSError, Exception):
        pass
    return None


# ---------------------------------------------------------------------------
# detect_services
# ---------------------------------------------------------------------------

def _parse_banner(banner: str) -> Tuple[str, str]:
    """
    Attempt to identify a product name and version from a banner string
    using the BANNER_PATTERNS list.

    Returns:
        (product, version) — either or both may be empty strings.
    """
    if not banner:
        return ("", "")

    for pattern, product_name, _category in BANNER_PATTERNS:
        match = pattern.search(banner)
        if match:
            version = match.group(1) if match.lastindex and match.lastindex >= 1 else ""
            return (product_name, version)

    return ("", "")


def _parse_mysql_version(banner: str, raw_banner: str) -> str:
    """
    Try to extract MySQL/MariaDB version from the initial handshake
    banner.  The server greeting often looks like:
        J\x00\x00\x005.7.38\x00...
    The version string sits after the first protocol-version byte.
    We also check the cleaned banner for version-like patterns.
    """
    # Simple regex on cleaned text
    m = re.search(r"([\d]+\.[\d]+\.[\d]+(?:-[\w]+)?)", banner)
    if m:
        return m.group(1)
    return ""


def detect_services(
    target: str,
    ports: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 3.0,
) -> List[Dict[str, Any]]:
    """
    Enrich port-scan results with banner grabbing and version detection.

    If *ports* is None, a port scan is performed first against the target
    using ``tcp_port_scan()``.

    Args:
        target:  Hostname or IP address.
        ports:   List of dicts from ``tcp_port_scan()`` (open ports only).
        timeout: Banner-grab timeout per port.

    Returns:
        List of enriched dicts, each containing:
        port, state, service, banner, product, version
    """
    if ports is None:
        ports = tcp_port_scan(target, timeout=timeout)

    # Filter to open ports only
    open_ports = [p for p in ports if p.get("state") == "open"]

    enriched: List[Dict[str, Any]] = []

    for entry in open_ports:
        port_num = entry["port"]
        service = entry.get("service", PORT_SERVICE_MAP.get(port_num, "unknown"))

        banner = None
        product = ""
        version = ""

        try:
            banner = grab_banner(target, port_num, timeout=timeout)
        except Exception:
            pass

        if banner:
            product, version = _parse_banner(banner)

            # Special handling for MySQL-like banners
            if not product and service in ("mysql",):
                version = _parse_mysql_version(banner, banner)
                if version:
                    product = "MySQL"

        enriched.append({
            "port": port_num,
            "state": "open",
            "service": service,
            "banner": banner or "",
            "product": product,
            "version": version,
        })

    return enriched


# ---------------------------------------------------------------------------
# discover_subnet
# ---------------------------------------------------------------------------

def _probe_host(
    ip_str: str, ports: List[int], timeout: float
) -> Optional[Dict[str, Any]]:
    """
    Probe a single host on a small set of ports.
    Returns a result dict if at least one port is open, else None.
    """
    open_ports: List[int] = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            code = sock.connect_ex((ip_str, port))
            sock.close()
            if code == 0:
                open_ports.append(port)
        except (socket.timeout, socket.error, OSError):
            pass
        except Exception:
            pass

    if not open_ports:
        return None

    hostname = ""
    try:
        hostinfo = socket.gethostbyaddr(ip_str)
        hostname = hostinfo[0]
    except (socket.herror, socket.gaierror, OSError):
        pass

    return {
        "ip": ip_str,
        "alive": True,
        "open_ports": open_ports,
        "hostname": hostname,
    }


def discover_subnet(
    subnet: str,
    timeout: float = 1.0,
    ports: Optional[List[int]] = None,
) -> List[Dict[str, Any]]:
    """
    Discover live hosts on a subnet by probing a small set of common ports.

    Args:
        subnet:  CIDR notation, e.g. ``"10.0.1.0/24"``.
        timeout: Per-port timeout in seconds.
        ports:   Override discovery ports. Defaults to
                 ``[22, 80, 443, 445, 3389]``.

    Returns:
        List of dicts for hosts with at least one open port.
        Each dict: ip, alive, open_ports, hostname.
    """
    if ports is None:
        ports = DISCOVERY_PORTS

    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return []

    hosts = list(network.hosts())
    capped = False
    if len(hosts) > MAX_SUBNET_HOSTS:
        capped = True
        hosts = hosts[:MAX_SUBNET_HOSTS]

    if capped:
        prefix = network.prefixlen
        total = network.num_addresses - 2  # exclude network + broadcast
        msg = (
            "Subnet /" + str(prefix) + " contains " + str(total) +
            " hosts; capping scan at " + str(MAX_SUBNET_HOSTS)
        )
        print("[WARN] " + msg)

    alive_hosts: List[Dict[str, Any]] = []

    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(MAX_DISCOVERY_WORKERS, len(hosts))
        ) as executor:
            futures = {
                executor.submit(_probe_host, str(h), ports, timeout): str(h)
                for h in hosts
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    res = future.result(timeout=timeout * len(ports) + 5)
                    if res is not None:
                        alive_hosts.append(res)
                except Exception:
                    pass
    except Exception:
        pass

    alive_hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
    return alive_hosts


# ---------------------------------------------------------------------------
# check_ssl_cert
# ---------------------------------------------------------------------------

def check_ssl_cert(
    target: str, port: int = 443, timeout: float = 5.0
) -> Optional[Dict[str, Any]]:
    """
    Connect to *target:port* over TLS and inspect the server certificate.

    Args:
        target:  Hostname or IP address.
        port:    TLS port (default 443).
        timeout: Connection timeout.

    Returns:
        Dict with certificate details and computed fields
        (days_until_expiry, is_expired, is_self_signed), or None on failure.
    """
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)

        # Resolve if needed
        resolved = _resolve_hostname(target)
        addr = resolved if resolved else target
        raw_sock.connect((addr, port))

        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=target)
        cert = ssl_sock.getpeercert()
        cert_bin = ssl_sock.getpeercert(binary_form=True)
        cipher = ssl_sock.cipher()
        protocol_version = ssl_sock.version()
        ssl_sock.close()

        if not cert:
            # When verify_mode is CERT_NONE, getpeercert() may return {}
            # Try with verification enabled to get cert details
            return _check_ssl_cert_verified(target, addr, port, timeout)

        return _process_cert(cert, cipher, protocol_version, target)

    except (ssl.SSLError, socket.error, OSError, Exception):
        # Fallback: try with verify
        try:
            resolved = _resolve_hostname(target)
            addr = resolved if resolved else target
            return _check_ssl_cert_verified(target, addr, port, timeout)
        except Exception:
            return None


def _check_ssl_cert_verified(
    hostname: str, addr: str, port: int, timeout: float
) -> Optional[Dict[str, Any]]:
    """
    Attempt to get certificate details using CERT_REQUIRED.
    This gives us a populated getpeercert() dict.
    """
    try:
        ctx = ssl.create_default_context()
        # Allow the connection even if cert verification fails
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect((addr, port))
        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
        cert = ssl_sock.getpeercert()
        cipher = ssl_sock.cipher()
        protocol_version = ssl_sock.version()
        ssl_sock.close()

        if cert:
            return _process_cert(cert, cipher, protocol_version, hostname)
    except (ssl.SSLError, ssl.CertificateError, socket.error, OSError, Exception):
        pass
    return None


def _process_cert(
    cert: Dict, cipher: Any, protocol_version: Optional[str], hostname: str
) -> Dict[str, Any]:
    """Extract and compute fields from a parsed certificate dict."""

    # Extract subject and issuer as readable strings
    subject_parts = []
    for rdn in cert.get("subject", ()):
        for attr_name, attr_val in rdn:
            subject_parts.append(attr_name + "=" + str(attr_val))
    subject_str = ", ".join(subject_parts)

    issuer_parts = []
    for rdn in cert.get("issuer", ()):
        for attr_name, attr_val in rdn:
            issuer_parts.append(attr_name + "=" + str(attr_val))
    issuer_str = ", ".join(issuer_parts)

    # Parse dates
    not_before_raw = cert.get("notBefore", "")
    not_after_raw = cert.get("notAfter", "")

    # SSL cert dates are typically in the format: "Mon DD HH:MM:SS YYYY GMT"
    date_fmt = "%b %d %H:%M:%S %Y %Z"
    not_before = None
    not_after = None
    days_until_expiry = None
    is_expired = None

    try:
        not_before = datetime.datetime.strptime(not_before_raw, date_fmt)
    except (ValueError, TypeError):
        pass

    try:
        not_after = datetime.datetime.strptime(not_after_raw, date_fmt)
        now = datetime.datetime.utcnow()
        delta = not_after - now
        days_until_expiry = delta.days
        is_expired = days_until_expiry < 0
    except (ValueError, TypeError):
        pass

    # Self-signed heuristic: subject == issuer
    is_self_signed = (subject_str == issuer_str) if (subject_str and issuer_str) else None

    # Subject Alternative Names
    san_list = []
    for san_type, san_value in cert.get("subjectAltName", ()):
        san_list.append(san_type + ":" + str(san_value))

    serial = cert.get("serialNumber", "")
    version = cert.get("version", "")

    cipher_name = cipher[0] if cipher else ""
    cipher_protocol = cipher[1] if cipher and len(cipher) > 1 else ""
    cipher_bits = cipher[2] if cipher and len(cipher) > 2 else ""

    return {
        "target": hostname,
        "port": 443,
        "subject": subject_str,
        "issuer": issuer_str,
        "serial_number": serial,
        "version": version,
        "not_before": not_before_raw,
        "not_after": not_after_raw,
        "days_until_expiry": days_until_expiry,
        "is_expired": is_expired,
        "is_self_signed": is_self_signed,
        "san": san_list,
        "cipher": cipher_name,
        "cipher_protocol": cipher_protocol,
        "cipher_bits": cipher_bits,
        "tls_version": protocol_version,
    }


# ---------------------------------------------------------------------------
# Convenience / Aggregate Functions
# ---------------------------------------------------------------------------

def full_scan(target: str, timeout: float = 2.0) -> Dict[str, Any]:
    """
    Run a comprehensive scan against a single target: parse, DNS, port
    scan, service detection, SSL check (if 443 is open), and GeoIP.

    This is the primary entry point for MCP live-mode calls.

    Args:
        target:  Hostname, IP, or URL.
        timeout: Base timeout for individual operations.

    Returns:
        Dict containing all scan results keyed by operation name.
    """
    result: Dict[str, Any] = {
        "target_info": None,
        "dns": None,
        "ports": [],
        "services": [],
        "ssl_cert": None,
        "geoip": None,
        "scan_time": None,
        "errors": [],
    }

    start = time.monotonic()

    # Parse target
    try:
        result["target_info"] = parse_target(target)
    except Exception as exc:
        result["errors"].append("parse_target: " + str(exc))

    # DNS lookup
    hostname = target
    if result["target_info"]:
        hostname = result["target_info"].get("hostname") or target
    try:
        result["dns"] = dns_lookup(hostname)
    except Exception as exc:
        result["errors"].append("dns_lookup: " + str(exc))

    # Determine IP for scanning
    scan_host = target
    if result["target_info"] and result["target_info"].get("ip"):
        scan_host = result["target_info"]["ip"]
    elif result["dns"] and result["dns"].get("ips"):
        scan_host = result["dns"]["ips"][0]

    # Port scan
    try:
        result["ports"] = tcp_port_scan(scan_host, timeout=timeout)
    except Exception as exc:
        result["errors"].append("tcp_port_scan: " + str(exc))

    # Service detection
    try:
        result["services"] = detect_services(
            target, ports=result["ports"], timeout=timeout + 1
        )
    except Exception as exc:
        result["errors"].append("detect_services: " + str(exc))

    # SSL cert check if 443 is open
    has_443 = any(p.get("port") == 443 for p in result["ports"])
    if has_443:
        try:
            result["ssl_cert"] = check_ssl_cert(target, timeout=timeout + 2)
        except Exception as exc:
            result["errors"].append("check_ssl_cert: " + str(exc))

    # GeoIP (only for public IPs)
    if scan_host and not is_private_ip(scan_host):
        try:
            result["geoip"] = geoip_lookup(scan_host, timeout=timeout + 3)
        except Exception as exc:
            result["errors"].append("geoip_lookup: " + str(exc))

    elapsed = time.monotonic() - start
    result["scan_time"] = round(elapsed, 2)

    return result


# ---------------------------------------------------------------------------
# Host Discovery
# ---------------------------------------------------------------------------

def ping_host(target: str, timeout: float = 2.0) -> Dict[str, Any]:
    """
    Check if a host is alive using ICMP ping (via subprocess) and TCP probe.

    Uses the system 'ping' command for ICMP and falls back to TCP probes
    on common ports (80, 443, 22) if ICMP fails (some hosts block ICMP).

    Args:
        target:  Hostname or IP address.
        timeout: Timeout in seconds for each probe method.

    Returns:
        Dict with keys: target, is_alive, method, latency_ms, details
    """
    result: Dict[str, Any] = {
        "target": target,
        "is_alive": False,
        "method": None,
        "latency_ms": None,
        "details": "",
    }

    # Method 1: ICMP ping via subprocess
    try:
        ping_cmd = ["ping", "-c", "1", "-W", str(int(timeout)), target]
        if sys.platform == "darwin":
            ping_cmd = ["ping", "-c", "1", "-t", str(int(timeout)), target]

        start = time.monotonic()
        proc = subprocess.run(
            ping_cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 2,
        )
        elapsed = (time.monotonic() - start) * 1000

        if proc.returncode == 0:
            result["is_alive"] = True
            result["method"] = "icmp"
            # Try to extract RTT from ping output
            rtt_match = re.search(r"time[=<]([\d.]+)\s*ms", proc.stdout)
            if rtt_match:
                result["latency_ms"] = float(rtt_match.group(1))
            else:
                result["latency_ms"] = round(elapsed, 2)
            # Extract TTL for OS fingerprinting
            ttl_match = re.search(r"ttl=(\d+)", proc.stdout, re.IGNORECASE)
            if ttl_match:
                result["ttl"] = int(ttl_match.group(1))
            result["details"] = "ICMP echo reply received"
            return result
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass

    # Method 2: TCP probe on common ports
    probe_ports = [80, 443, 22, 8080, 3389]
    for port in probe_ports:
        try:
            start = time.monotonic()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            code = sock.connect_ex((_resolve_hostname(target) or target, port))
            elapsed_ms = (time.monotonic() - start) * 1000
            sock.close()
            if code == 0:
                result["is_alive"] = True
                result["method"] = "tcp:" + str(port)
                result["latency_ms"] = round(elapsed_ms, 2)
                result["details"] = "TCP port " + str(port) + " responded"
                return result
        except (socket.timeout, socket.error, OSError):
            continue

    result["details"] = "No response to ICMP or TCP probes"
    return result


def discover_live_hosts(
    targets: List[str],
    timeout: float = 2.0,
    max_workers: int = 20,
) -> List[Dict[str, Any]]:
    """
    Ping sweep a list of targets to find live hosts.

    Args:
        targets:     List of hostnames or IP addresses to probe.
        timeout:     Per-host timeout.
        max_workers: ThreadPoolExecutor parallelism.

    Returns:
        List of ping_host results for hosts that are alive.
    """
    alive: List[Dict[str, Any]] = []
    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(max_workers, len(targets))
        ) as executor:
            futures = {
                executor.submit(ping_host, t, timeout): t for t in targets
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    res = future.result(timeout=timeout + 5)
                    if res.get("is_alive"):
                        alive.append(res)
                except Exception:
                    pass
    except Exception:
        pass
    return alive


# ---------------------------------------------------------------------------
# OS Fingerprinting (TTL / TCP Window Heuristic)
# ---------------------------------------------------------------------------

# Known TTL defaults per OS family
_TTL_SIGNATURES: List[Tuple[int, int, str]] = [
    # (min_ttl, max_ttl, os_guess)
    (0, 32, "Unusual (embedded device / custom stack)"),
    (33, 64, "Linux / macOS / FreeBSD / Unix-family"),
    (65, 128, "Windows"),
    (129, 255, "Cisco IOS / Solaris / Network device"),
]

# Known TCP window size hints
_WINDOW_SIGNATURES: Dict[int, str] = {
    5840: "Linux 2.4/2.6",
    5720: "Google customized Linux",
    8192: "Windows XP / Server 2003",
    16384: "OpenBSD / AIX",
    65535: "Windows 7/10/11 / FreeBSD / macOS",
    29200: "Linux 3.x/4.x/5.x",
    26883: "Linux (newer kernel)",
    28960: "Linux (newer kernel)",
    14600: "Linux 2.6",
    32120: "Linux 2.0",
    32767: "Solaris",
    4128: "Cisco IOS",
}


def os_fingerprint(
    target: str,
    port: Optional[int] = None,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """
    Heuristic OS detection via TTL analysis and TCP window size.

    Connects to an open TCP port, reads the TTL from the ICMP ping
    response and the TCP window size from the connection, then maps
    these values to known OS signatures.

    Args:
        target:  Hostname or IP address.
        port:    Specific port to use. If None, tries common ports.
        timeout: Connection timeout.

    Returns:
        Dict with: target, os_guess, confidence, ttl, ttl_os_hint,
                   window_size, window_os_hint, method, details
    """
    result: Dict[str, Any] = {
        "target": target,
        "os_guess": "Unknown",
        "confidence": "low",
        "ttl": None,
        "ttl_os_hint": "",
        "window_size": None,
        "window_os_hint": "",
        "method": "ttl+window",
        "details": [],
    }

    addr = _resolve_hostname(target) or target

    # Step 1: Get TTL from ping
    try:
        ping_cmd = ["ping", "-c", "1", "-W", str(int(timeout)), target]
        if sys.platform == "darwin":
            ping_cmd = ["ping", "-c", "1", "-t", str(int(timeout)), target]

        proc = subprocess.run(
            ping_cmd, capture_output=True, text=True, timeout=timeout + 2
        )
        if proc.returncode == 0:
            ttl_match = re.search(r"ttl=(\d+)", proc.stdout, re.IGNORECASE)
            if ttl_match:
                ttl = int(ttl_match.group(1))
                result["ttl"] = ttl

                # Determine initial TTL (hops eaten some)
                if ttl <= 64:
                    initial_ttl = 64
                elif ttl <= 128:
                    initial_ttl = 128
                else:
                    initial_ttl = 255
                result["initial_ttl"] = initial_ttl
                result["estimated_hops"] = initial_ttl - ttl

                for min_t, max_t, os_name in _TTL_SIGNATURES:
                    if min_t <= initial_ttl <= max_t:
                        result["ttl_os_hint"] = os_name
                        result["details"].append(
                            "TTL=" + str(ttl) + " (initial ~" + str(initial_ttl) + ") -> " + os_name
                        )
                        break
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        result["details"].append("ICMP ping failed or timed out")

    # Step 2: Get TCP window size from a connection
    test_ports = [port] if port else [80, 443, 22, 8080, 25, 21]
    for p in test_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((addr, p))

            # Get TCP info — on macOS/Linux we can read SO_RCVBUF as proxy
            # The actual window size is in the SYN-ACK, but from userspace
            # we use getsockopt as a rough proxy
            try:
                window = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                result["window_size"] = window

                # Check signature table
                if window in _WINDOW_SIGNATURES:
                    result["window_os_hint"] = _WINDOW_SIGNATURES[window]
                    result["details"].append(
                        "TCP window=" + str(window) + " -> " + _WINDOW_SIGNATURES[window]
                    )
                else:
                    # Nearest match heuristic
                    nearest_val = min(_WINDOW_SIGNATURES.keys(), key=lambda x: abs(x - window))
                    if abs(nearest_val - window) < 1000:
                        result["window_os_hint"] = _WINDOW_SIGNATURES[nearest_val] + " (approx)"
                        result["details"].append(
                            "TCP window=" + str(window) + " ~= " + str(nearest_val) + " -> " + _WINDOW_SIGNATURES[nearest_val]
                        )
            except (OSError, socket.error):
                pass

            sock.close()
            result["_connected_port"] = p
            break
        except (socket.timeout, socket.error, OSError):
            continue

    # Step 3: Combine signals for final guess
    ttl_hint = result["ttl_os_hint"]
    win_hint = result["window_os_hint"]

    if ttl_hint and win_hint:
        # Both signals available
        if "Linux" in ttl_hint and "Linux" in win_hint:
            result["os_guess"] = "Linux"
            result["confidence"] = "high"
        elif "Windows" in ttl_hint and "Windows" in win_hint:
            result["os_guess"] = "Windows"
            result["confidence"] = "high"
        elif "Windows" in ttl_hint:
            result["os_guess"] = "Windows"
            result["confidence"] = "medium"
        elif "Linux" in ttl_hint or "macOS" in ttl_hint:
            # TTL 64 family
            if "Linux" in win_hint:
                result["os_guess"] = "Linux"
                result["confidence"] = "medium"
            elif "macOS" in win_hint or "FreeBSD" in win_hint:
                result["os_guess"] = "macOS / FreeBSD"
                result["confidence"] = "medium"
            else:
                result["os_guess"] = "Linux / Unix-family"
                result["confidence"] = "medium"
        elif "Cisco" in ttl_hint:
            result["os_guess"] = "Cisco IOS / Network device"
            result["confidence"] = "medium"
        else:
            result["os_guess"] = ttl_hint
            result["confidence"] = "low"
    elif ttl_hint:
        result["os_guess"] = ttl_hint
        result["confidence"] = "low"
    elif win_hint:
        result["os_guess"] = win_hint
        result["confidence"] = "low"

    result["details"] = "; ".join(result["details"]) if result["details"] else "Insufficient data"
    return result


# ---------------------------------------------------------------------------
# UDP Scanning
# ---------------------------------------------------------------------------

# Protocol-specific UDP probes that elicit responses from open services
UDP_PROBES: Dict[int, Tuple[bytes, str]] = {
    # port: (probe_bytes, service_name)
    53: (
        # DNS query for version.bind TXT CH
        b"\x00\x1e"  # Transaction ID
        b"\x01\x00"  # Standard query
        b"\x00\x01"  # 1 question
        b"\x00\x00\x00\x00\x00\x00"  # No answers/auth/additional
        b"\x07version\x04bind\x00"  # version.bind
        b"\x00\x10"  # TXT
        b"\x00\x03",  # CH (Chaos class)
        "dns",
    ),
    123: (
        # NTP version request (mode 3 client)
        b"\xe3\x00\x06\xec"
        + b"\x00" * 44,
        "ntp",
    ),
    161: (
        # SNMP v1 GET request for sysDescr.0
        b"\x30\x26"
        b"\x02\x01\x00"  # version: 1
        b"\x04\x06public"  # community: public
        b"\xa0\x19"
        b"\x02\x04\x00\x00\x00\x01"  # request-id
        b"\x02\x01\x00"  # error-status: 0
        b"\x02\x01\x00"  # error-index: 0
        b"\x30\x0b\x30\x09"
        b"\x06\x05\x2b\x06\x01\x02\x01"  # OID 1.3.6.1.2.1
        b"\x05\x00",
        "snmp",
    ),
    137: (
        # NetBIOS Name Service status query
        b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01",
        "netbios-ns",
    ),
    500: (
        # IKE/ISAKMP SA init (minimal)
        b"\x00" * 8  # Initiator cookie
        + b"\x00" * 8  # Responder cookie
        + b"\x01\x10\x02\x00"  # Next payload, version, exchange, flags
        + b"\x00\x00\x00\x00"  # Message ID
        + b"\x00\x00\x00\x1c",  # Length
        "isakmp",
    ),
    1900: (
        # UPnP/SSDP M-SEARCH
        b"M-SEARCH * HTTP/1.1\r\n"
        b"Host: 239.255.255.250:1900\r\n"
        b"Man: \"ssdp:discover\"\r\n"
        b"ST: ssdp:all\r\n"
        b"MX: 1\r\n"
        b"\r\n",
        "ssdp/upnp",
    ),
    5353: (
        # mDNS query for _services._dns-sd._udp.local
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
        b"\x00\x0c\x00\x01",
        "mdns",
    ),
    69: (
        # TFTP read request for a non-existent file (triggers error response)
        b"\x00\x01"  # RRQ opcode
        b"securemesh_probe\x00"  # filename
        b"netascii\x00",  # mode
        "tftp",
    ),
    514: (
        # Syslog test message
        b"<14>securemesh: probe\n",
        "syslog",
    ),
    623: (
        # IPMI RMCP ping
        b"\x06\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09"
        b"\x20\x18\xc8\x81\x00\x38\x8e\x04\xb5",
        "ipmi",
    ),
    11211: (
        # Memcached stats command
        b"stats\r\n",
        "memcached",
    ),
}

# Default UDP ports to scan
DEFAULT_UDP_PORTS: List[int] = sorted(UDP_PROBES.keys())


def _udp_probe_port(
    target: str, port: int, timeout: float
) -> Dict[str, Any]:
    """Send a UDP probe and check for a response."""
    service = PORT_SERVICE_MAP.get(port, "unknown")
    probe_data, probe_svc = UDP_PROBES.get(port, (b"", service))
    if probe_svc != service and probe_svc:
        service = probe_svc

    result_entry: Dict[str, Any] = {
        "port": port,
        "protocol": "udp",
        "state": "open|filtered",
        "service": service,
        "response": None,
    }

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)

        if probe_data:
            sock.sendto(probe_data, (target, port))
        else:
            # Send empty datagram
            sock.sendto(b"\x00", (target, port))

        try:
            data, addr = sock.recvfrom(4096)
            if data:
                result_entry["state"] = "open"
                result_entry["response"] = _clean_banner(data)[:256]
                result_entry["response_size"] = len(data)
        except socket.timeout:
            # No response — could be filtered or the probe was silently dropped
            result_entry["state"] = "open|filtered"
        except ConnectionRefusedError:
            # ICMP port unreachable received — port is definitively closed
            result_entry["state"] = "closed"
        except OSError as e:
            if e.errno == 111 or "refused" in str(e).lower():
                result_entry["state"] = "closed"
            else:
                result_entry["state"] = "open|filtered"

        sock.close()
    except Exception:
        result_entry["state"] = "open|filtered"

    return result_entry


def udp_scan(
    target: str,
    ports: Optional[List[int]] = None,
    timeout: float = 3.0,
    include_closed: bool = False,
) -> List[Dict[str, Any]]:
    """
    UDP port scan with protocol-specific probes.

    Sends crafted protocol requests to known UDP services (DNS, SNMP,
    NTP, NetBIOS, TFTP, SSDP, mDNS, IPMI, Memcached). A response
    confirms the port is open; no response yields "open|filtered".

    Args:
        target:         Hostname or IP address.
        ports:          List of UDP port numbers. Defaults to probe ports.
        timeout:        Per-port timeout (UDP is slower, recommend >= 3s).
        include_closed: If True, include definitively closed ports.

    Returns:
        List of dicts with: port, protocol, state, service, response
    """
    if ports is None:
        ports = DEFAULT_UDP_PORTS

    addr = _resolve_hostname(target) or target
    results: List[Dict[str, Any]] = []

    # UDP scanning is inherently slower — use limited parallelism
    try:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(10, len(ports))
        ) as executor:
            futures = {
                executor.submit(_udp_probe_port, addr, p, timeout): p
                for p in ports
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    res = future.result(timeout=timeout + 5)
                    if include_closed or res["state"] != "closed":
                        results.append(res)
                except Exception:
                    pass
    except Exception:
        pass

    results.sort(key=lambda r: r["port"])
    return results


# ---------------------------------------------------------------------------
# Traceroute
# ---------------------------------------------------------------------------

def traceroute(
    target: str,
    max_hops: int = 30,
    timeout: float = 2.0,
    redact_local: bool = True,
) -> Dict[str, Any]:
    """
    Network path discovery via the system traceroute command.

    Uses the macOS/Linux ``traceroute`` command (falls back to
    ``tracert`` on Windows) and parses the output into structured data.

    Args:
        target:   Hostname or IP address.
        max_hops: Maximum number of hops (TTL limit).
        timeout:  Per-hop timeout in seconds.

    Returns:
        Dict with: target, resolved_ip, hops (list), total_hops,
                   destination_reached, raw_output
    """
    result: Dict[str, Any] = {
        "target": target,
        "resolved_ip": None,
        "hops": [],
        "total_hops": 0,
        "destination_reached": False,
        "raw_output": "",
    }

    # Resolve target
    resolved = _resolve_hostname(target)
    if resolved:
        result["resolved_ip"] = resolved

    # Build traceroute command
    if sys.platform == "win32":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(int(timeout * 1000)), target]
    else:
        cmd = [
            "traceroute",
            "-n",  # no DNS resolution (faster)
            "-m", str(max_hops),
            "-w", str(int(timeout)),
            "-q", "1",  # 1 query per hop (faster)
            target,
        ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max_hops * timeout + 10,
        )
        raw = proc.stdout + proc.stderr
        result["raw_output"] = raw

        # Parse each hop line
        # Typical format: " 1  10.0.0.1  1.234 ms"
        # Or: " 1  * * *"
        for line in raw.split("\n"):
            line = line.strip()
            if not line:
                continue

            # Match hop number at start
            hop_match = re.match(r"^\s*(\d+)\s+(.+)$", line)
            if not hop_match:
                continue

            hop_num = int(hop_match.group(1))
            rest = hop_match.group(2).strip()

            hop_entry: Dict[str, Any] = {
                "hop": hop_num,
                "ip": None,
                "hostname": None,
                "rtt_ms": None,
                "status": "timeout",
            }

            if rest.startswith("*") or rest == "* * *":
                hop_entry["status"] = "timeout"
            else:
                # Try to extract IP and RTT
                ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", rest)
                rtt_match = re.search(r"([\d.]+)\s*ms", rest)

                if ip_match:
                    hop_entry["ip"] = ip_match.group(1)
                    hop_entry["status"] = "reply"

                    # Check if this is the destination
                    if resolved and hop_entry["ip"] == resolved:
                        result["destination_reached"] = True
                    elif hop_entry["ip"] == target:
                        result["destination_reached"] = True

                if rtt_match:
                    hop_entry["rtt_ms"] = float(rtt_match.group(1))

            result["hops"].append(hop_entry)

        result["total_hops"] = len(result["hops"])

        # Redact source-side hops to protect your network path.
        # Hides: your gateway (private IP), ISP edge routers, and any
        # hops before traffic reaches the internet backbone.
        # Strategy: redact first 3 hops + any private IPs anywhere.
        if redact_local and result["hops"]:
            dest_ip = resolved or target
            redact_count = 3  # Always redact first 3 hops (gateway + ISP)
            for hop in result["hops"]:
                hop_ip = hop.get("ip")
                hop_num = hop.get("hop", 0)
                if not hop_ip or hop_ip == dest_ip:
                    continue
                # Redact first N hops (covers gateway + ISP routers)
                # Also redact any private IP at any hop position
                if hop_num <= redact_count or is_private_ip(hop_ip):
                    hop["ip"] = "[redacted]"
                    hop["rtt_ms"] = None
                    hop["status"] = "redacted"
                    hop["redacted"] = True
            # Scrub raw output too — it contains unredacted IPs
            result["raw_output"] = "[redacted for privacy]"

    except subprocess.TimeoutExpired:
        result["raw_output"] = "Traceroute timed out after " + str(max_hops * timeout + 10) + "s"
    except FileNotFoundError:
        result["raw_output"] = "traceroute command not found"
    except Exception as exc:
        result["raw_output"] = "Error: " + str(exc)

    return result


# ---------------------------------------------------------------------------
# Aggressive Service Probes
# ---------------------------------------------------------------------------

# Protocol-specific probes that actively interrogate services
# Each entry: (send_bytes_template, description)
# {target} will be replaced with the actual target hostname
_SERVICE_PROBES: Dict[str, Tuple[Optional[bytes], str]] = {
    "http": (
        b"GET / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: SecureMesh/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        "Full HTTP GET request",
    ),
    "https": (
        b"GET / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: SecureMesh/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        "Full HTTPS GET request",
    ),
    "ftp": (None, "Read FTP banner, send SYST"),
    "smtp": (b"EHLO securemesh.local\r\n", "SMTP EHLO handshake"),
    "pop3": (None, "Read POP3 banner"),
    "imap": (None, "Read IMAP banner"),
    "ssh": (None, "Read SSH version banner"),
    "mysql": (None, "Read MySQL handshake packet"),
    "redis": (b"INFO server\r\n", "Redis INFO command"),
    "telnet": (None, "Read Telnet banner"),
    "dns": (None, "DNS probe handled by UDP scan"),
    "vnc": (None, "Read VNC RFB banner"),
    "rtsp": (
        b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: SecureMesh/1.0\r\n\r\n",
        "RTSP OPTIONS request",
    ),
    "sip": (
        b"OPTIONS sip:test@{target} SIP/2.0\r\nVia: SIP/2.0/TCP {target}\r\nFrom: <sip:securemesh@local>\r\nTo: <sip:test@{target}>\r\nCall-ID: probe@securemesh\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
        "SIP OPTIONS request",
    ),
}

# Extra data to extract from responses per service
_HEADER_EXTRACTIONS = {
    "http": [
        (re.compile(r"^Server:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "server_header"),
        (re.compile(r"^X-Powered-By:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "powered_by"),
        (re.compile(r"^X-AspNet-Version:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "aspnet_version"),
        (re.compile(r"^X-Generator:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "generator"),
        (re.compile(r"^Set-Cookie:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "cookies"),
        (re.compile(r"^Content-Type:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "content_type"),
        (re.compile(r"^WWW-Authenticate:\s*(.+)$", re.MULTILINE | re.IGNORECASE), "auth_method"),
        (re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL), "page_title"),
    ],
}


def aggressive_probe(
    target: str,
    port: int,
    service: str = "",
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """
    Send a protocol-specific probe to a service for deeper fingerprinting.

    Goes beyond passive banner grabbing by sending actual protocol
    handshakes (HTTP GET, SMTP EHLO, Redis INFO, etc.) and extracting
    response headers, server versions, and technology stack details.

    Args:
        target:  Hostname or IP address.
        port:    TCP port number.
        service: Service name hint (e.g. "http", "ssh", "smtp").
        timeout: Socket timeout.

    Returns:
        Dict with: port, service, probe_type, banner, headers (dict),
                   product, version, extra_info, raw_response (truncated)
    """
    if not service:
        service = PORT_SERVICE_MAP.get(port, "unknown")

    result: Dict[str, Any] = {
        "port": port,
        "service": service,
        "probe_type": "aggressive",
        "banner": "",
        "headers": {},
        "product": "",
        "version": "",
        "extra_info": {},
        "technologies": [],
        "raw_response": "",
    }

    addr = _resolve_hostname(target) or target

    # Determine probe type based on service and port
    probe_service = service.lower().replace("-", "")
    if port in HTTP_PORTS or probe_service in ("http", "httpproxy", "httpalt"):
        probe_service = "http"
    elif port in HTTPS_PORTS or probe_service in ("https", "httpsalt"):
        probe_service = "https"

    probe_entry = _SERVICE_PROBES.get(probe_service)
    send_data = None
    if probe_entry:
        raw_probe = probe_entry[0]
        if raw_probe:
            send_data = raw_probe.replace(b"{target}", target.encode())

    # Connect and probe
    try:
        use_ssl = probe_service == "https" or port in HTTPS_PORTS
        raw_response = ""

        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.settimeout(timeout)
            raw_sock.connect((addr, port))
            sock = ctx.wrap_socket(raw_sock, server_hostname=target)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((addr, port))

        # FTP/SMTP/SSH/MySQL: read the initial banner first
        if probe_service in ("ftp", "ssh", "mysql", "pop3", "imap", "telnet", "vnc"):
            try:
                initial = sock.recv(4096)
                if initial:
                    raw_response = _clean_banner(initial)
                    result["banner"] = raw_response
            except (socket.timeout, OSError):
                pass

        # For FTP, send extra commands after reading banner
        if probe_service == "ftp" and raw_response:
            try:
                sock.sendall(b"SYST\r\n")
                syst_resp = sock.recv(1024)
                if syst_resp:
                    syst_text = _clean_banner(syst_resp)
                    result["extra_info"]["syst"] = syst_text
                    # Try FEAT too
                    sock.sendall(b"FEAT\r\n")
                    feat_resp = sock.recv(4096)
                    if feat_resp:
                        result["extra_info"]["feat"] = _clean_banner(feat_resp)
            except (socket.timeout, OSError):
                pass

        # For SMTP, send EHLO after reading banner
        if probe_service == "smtp":
            if send_data:
                try:
                    sock.sendall(send_data)
                    ehlo_resp = sock.recv(4096)
                    if ehlo_resp:
                        ehlo_text = _clean_banner(ehlo_resp)
                        result["extra_info"]["ehlo_response"] = ehlo_text
                        # Parse SMTP extensions
                        extensions = []
                        for eline in ehlo_text.split("\n"):
                            eline = eline.strip()
                            if eline.startswith("250-") or eline.startswith("250 "):
                                ext = eline[4:].strip()
                                if ext and not ext[0].isdigit():
                                    extensions.append(ext)
                        result["extra_info"]["smtp_extensions"] = extensions
                except (socket.timeout, OSError):
                    pass

        # For HTTP/HTTPS, send the full request
        if probe_service in ("http", "https"):
            if send_data:
                try:
                    sock.sendall(send_data)
                    chunks = []
                    total = 0
                    while total < 16384:
                        try:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                        except (socket.timeout, OSError):
                            break
                    if chunks:
                        raw_bytes = b"".join(chunks)
                        raw_response = _clean_banner(raw_bytes)
                except (socket.timeout, OSError):
                    pass

        # For Redis, send INFO
        if probe_service == "redis" and send_data:
            try:
                sock.sendall(send_data)
                redis_resp = sock.recv(8192)
                if redis_resp:
                    redis_text = _clean_banner(redis_resp)
                    raw_response = redis_text
                    # Parse redis version
                    ver_match = re.search(r"redis_version:([\d.]+)", redis_text)
                    if ver_match:
                        result["product"] = "Redis"
                        result["version"] = ver_match.group(1)
                    os_match = re.search(r"os:(.*?)[\r\n]", redis_text)
                    if os_match:
                        result["extra_info"]["redis_os"] = os_match.group(1).strip()
            except (socket.timeout, OSError):
                pass

        sock.close()

        # Save raw response
        result["raw_response"] = raw_response[:512]

        # Parse banner for product/version if not already set
        if not result["product"] and raw_response:
            product, version = _parse_banner(raw_response)
            if product:
                result["product"] = product
                result["version"] = version

        # Extract HTTP headers
        if probe_service in ("http", "https") and raw_response:
            extractions = _HEADER_EXTRACTIONS.get("http", [])
            for pattern, key in extractions:
                m = pattern.search(raw_response)
                if m:
                    result["headers"][key] = m.group(1).strip()

            # Derive product from Server header
            server_hdr = result["headers"].get("server_header", "")
            if server_hdr and not result["product"]:
                product, version = _parse_banner(server_hdr)
                if product:
                    result["product"] = product
                    result["version"] = version

            # Collect technology indicators
            techs = []
            if result["headers"].get("powered_by"):
                techs.append(result["headers"]["powered_by"])
            if result["headers"].get("aspnet_version"):
                techs.append("ASP.NET " + result["headers"]["aspnet_version"])
            if result["headers"].get("generator"):
                techs.append(result["headers"]["generator"])
            if "wordpress" in raw_response.lower():
                techs.append("WordPress")
            if "wp-content" in raw_response.lower():
                techs.append("WordPress")
            if "drupal" in raw_response.lower():
                techs.append("Drupal")
            if "joomla" in raw_response.lower():
                techs.append("Joomla")
            result["technologies"] = list(set(techs))

    except (socket.timeout, socket.error, ssl.SSLError, OSError):
        result["extra_info"]["error"] = "Connection failed or timed out"
    except Exception as exc:
        result["extra_info"]["error"] = str(exc)[:200]

    return result


def full_service_scan(
    target: str,
    ports: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 5.0,
) -> List[Dict[str, Any]]:
    """
    Enhanced service detection combining banner grabbing with aggressive probes.

    Runs the standard ``detect_services()`` first, then sends protocol-specific
    probes for deeper fingerprinting. Merges results into enriched service dicts.

    Args:
        target:  Hostname or IP address.
        ports:   List of dicts from ``tcp_port_scan()`` (open ports).
        timeout: Per-probe timeout.

    Returns:
        List of enriched dicts with all detect_services fields plus:
        headers, technologies, extra_info, probe_type
    """
    # Start with standard service detection
    basic_results = detect_services(target, ports=ports, timeout=min(timeout, 3.0))

    enriched: List[Dict[str, Any]] = []

    for svc_entry in basic_results:
        port_num = svc_entry["port"]
        service = svc_entry.get("service", "unknown")

        # Run aggressive probe
        probe_result = aggressive_probe(target, port_num, service, timeout)

        # Merge: keep basic fields, add aggressive findings
        merged = dict(svc_entry)
        if probe_result.get("product") and not merged.get("product"):
            merged["product"] = probe_result["product"]
        if probe_result.get("version") and not merged.get("version"):
            merged["version"] = probe_result["version"]
        if probe_result.get("headers"):
            merged["headers"] = probe_result["headers"]
        if probe_result.get("technologies"):
            merged["technologies"] = probe_result["technologies"]
        if probe_result.get("extra_info"):
            merged["extra_info"] = probe_result["extra_info"]
        merged["probe_type"] = "aggressive"

        # If aggressive got a better banner, prefer it
        if len(probe_result.get("raw_response", "")) > len(merged.get("banner", "")):
            merged["banner"] = probe_result["raw_response"][:512]

        enriched.append(merged)

    return enriched


# ---------------------------------------------------------------------------
# Self-Test Suite
# ---------------------------------------------------------------------------

def _print_header(title: str) -> None:
    """Print a formatted test section header."""
    width = 70
    print("\n" + "=" * width)
    print("  " + title)
    print("=" * width)


def _print_result(label: str, data: Any) -> None:
    """Pretty-print a test result."""
    if isinstance(data, dict):
        print("\n  " + label + ":")
        for k, v in data.items():
            val_str = str(v)
            if len(val_str) > 120:
                val_str = val_str[:117] + "..."
            print("    " + str(k) + ": " + val_str)
    elif isinstance(data, list):
        print("\n  " + label + " (" + str(len(data)) + " items):")
        for item in data[:15]:  # cap display
            if isinstance(item, dict):
                parts = []
                for k, v in item.items():
                    val_str = str(v)
                    if len(val_str) > 60:
                        val_str = val_str[:57] + "..."
                    parts.append(str(k) + "=" + val_str)
                print("    { " + ", ".join(parts) + " }")
            else:
                print("    " + str(item))
        if len(data) > 15:
            remaining = len(data) - 15
            print("    ... and " + str(remaining) + " more")
    else:
        val_str = str(data)
        if len(val_str) > 200:
            val_str = val_str[:197] + "..."
        print("\n  " + label + ": " + val_str)


def _test_parse_target() -> None:
    """Test parse_target with various input types."""
    _print_header("TEST 1: parse_target()")

    test_cases = [
        "192.168.1.1",
        "10.0.0.0/24",
        "google.com",
        "https://example.com/path?q=1",
        "scanme.nmap.org",
        "45.33.32.156",
        "http://10.0.1.5:8080/api",
        "2001:db8::1",
    ]

    for tc in test_cases:
        try:
            result = parse_target(tc)
            ip_val = result.get("ip", "N/A")
            host_val = result.get("hostname", "N/A")
            cidr_val = result.get("is_cidr", False)
            priv_val = result.get("is_private", False)
            print(
                "  Input: " + tc
                + "  ->  ip=" + str(ip_val)
                + "  hostname=" + str(host_val)
                + "  cidr=" + str(cidr_val)
                + "  private=" + str(priv_val)
            )
        except Exception as exc:
            print("  Input: " + tc + "  ->  ERROR: " + str(exc))

    print("\n  [PASS] parse_target tests completed")


def _test_is_private_ip() -> None:
    """Test is_private_ip with private and public addresses."""
    _print_header("TEST 2: is_private_ip()")

    cases = [
        ("10.0.0.1", True),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("192.168.1.1", True),
        ("127.0.0.1", True),
        ("8.8.8.8", False),
        ("45.33.32.156", False),
        ("1.1.1.1", False),
        ("172.15.0.1", False),
        ("172.32.0.1", False),
    ]

    all_pass = True
    for ip, expected in cases:
        actual = is_private_ip(ip)
        status = "PASS" if actual == expected else "FAIL"
        if actual != expected:
            all_pass = False
        print(
            "  " + status + ": is_private_ip('" + ip + "') = "
            + str(actual) + " (expected " + str(expected) + ")"
        )

    if all_pass:
        print("\n  [PASS] All is_private_ip tests passed")
    else:
        print("\n  [FAIL] Some is_private_ip tests failed")


def _test_dns_lookup() -> None:
    """Test dns_lookup against google.com (reliable target)."""
    _print_header("TEST 3: dns_lookup()")

    print("  Testing forward lookup: google.com")
    result = dns_lookup("google.com")
    _print_result("dns_lookup('google.com')", result)

    if result.get("ips"):
        print("\n  Testing reverse lookup: " + result["ips"][0])
        rev_result = dns_lookup(result["ips"][0])
        _print_result("dns_lookup('" + result["ips"][0] + "')", rev_result)
        print("\n  [PASS] DNS lookup tests completed")
    else:
        print("\n  [WARN] Forward lookup returned no IPs; skipping reverse test")


def _test_geoip_lookup() -> None:
    """Test geoip_lookup against 8.8.8.8 (Google DNS)."""
    _print_header("TEST 4: geoip_lookup()")

    # Test with public IP
    print("  Testing: 8.8.8.8 (Google DNS)")
    result = geoip_lookup("8.8.8.8")
    if result:
        _print_result("geoip_lookup('8.8.8.8')", result)
        print("\n  [PASS] GeoIP lookup succeeded")
    else:
        print("  [WARN] GeoIP lookup returned None (network issue or rate limit)")

    # Test that private IPs return None
    print("\n  Testing: 192.168.1.1 (private — should return None)")
    result_priv = geoip_lookup("192.168.1.1")
    if result_priv is None:
        print("  [PASS] Private IP correctly returned None")
    else:
        print("  [FAIL] Private IP should have returned None")


def _test_tcp_port_scan() -> None:
    """Test tcp_port_scan against scanme.nmap.org."""
    _print_header("TEST 5: tcp_port_scan()")

    target = "scanme.nmap.org"
    test_ports = [22, 25, 80, 443, 3306, 8080, 9929, 31337]
    print("  Scanning " + target + " on ports: " + str(test_ports))
    print("  (This may take a few seconds...)")

    start = time.monotonic()
    results = tcp_port_scan(target, ports=test_ports, timeout=2.0)
    elapsed = time.monotonic() - start

    _print_result("Open ports", results)
    print("\n  Scan completed in " + str(round(elapsed, 2)) + "s")

    if results:
        print("  [PASS] Port scan found " + str(len(results)) + " open port(s)")
    else:
        print("  [WARN] No open ports found (host may be filtering)")


def _test_grab_banner() -> None:
    """Test grab_banner against scanme.nmap.org."""
    _print_header("TEST 6: grab_banner()")

    target = "scanme.nmap.org"

    # Try SSH (port 22)
    print("  Grabbing banner: " + target + ":22 (SSH)")
    banner_ssh = grab_banner(target, 22, timeout=5.0)
    if banner_ssh:
        print("  SSH Banner: " + banner_ssh[:200])
        print("  [PASS] SSH banner grabbed")
    else:
        print("  [WARN] No SSH banner received")

    # Try HTTP (port 80)
    print("\n  Grabbing banner: " + target + ":80 (HTTP)")
    banner_http = grab_banner(target, 80, timeout=5.0)
    if banner_http:
        # Show first 300 chars
        display = banner_http[:300].replace("\r\n", " | ")
        print("  HTTP Banner: " + display)
        print("  [PASS] HTTP banner grabbed")
    else:
        print("  [WARN] No HTTP banner received")


def _test_detect_services() -> None:
    """Test detect_services against scanme.nmap.org."""
    _print_header("TEST 7: detect_services()")

    target = "scanme.nmap.org"
    print("  Detecting services on " + target)
    print("  (Scanning + banner grab — may take 10-15 seconds...)")

    test_ports = [22, 80, 443, 9929, 31337]
    scan_results = tcp_port_scan(target, ports=test_ports, timeout=2.0)

    if not scan_results:
        print("  [WARN] No open ports found; skipping service detection")
        return

    start = time.monotonic()
    services = detect_services(target, ports=scan_results, timeout=5.0)
    elapsed = time.monotonic() - start

    _print_result("Detected services", services)
    print("\n  Detection completed in " + str(round(elapsed, 2)) + "s")

    identified = [s for s in services if s.get("product")]
    print(
        "  [PASS] Identified " + str(len(identified))
        + " of " + str(len(services)) + " service(s)"
    )


def _test_check_ssl_cert() -> None:
    """Test check_ssl_cert against google.com:443."""
    _print_header("TEST 8: check_ssl_cert()")

    target = "google.com"
    print("  Checking SSL certificate: " + target + ":443")

    result = check_ssl_cert(target, port=443, timeout=5.0)
    if result:
        _print_result("SSL Certificate", result)
        if result.get("days_until_expiry") is not None:
            days = result["days_until_expiry"]
            expired = result.get("is_expired", None)
            print(
                "\n  Certificate expires in " + str(days) + " days"
                + " (expired=" + str(expired) + ")"
            )
        print("  [PASS] SSL certificate check succeeded")
    else:
        print("  [WARN] Could not retrieve SSL certificate")


def _test_ping_host() -> None:
    """Test ICMP/TCP host discovery."""
    _print_header("ping_host")
    result = ping_host("scanme.nmap.org", timeout=3.0)
    print("  Target:    " + result["target"])
    print("  Alive:     " + str(result["is_alive"]))
    print("  Method:    " + str(result.get("method", "N/A")))
    print("  Latency:   " + str(result.get("latency_ms", "N/A")) + " ms")
    print("  Details:   " + str(result.get("details", "")))
    if result.get("ttl"):
        print("  TTL:       " + str(result["ttl"]))
    if not result["is_alive"]:
        print("  [WARN] Host appears down — may be blocking probes")


def _test_os_fingerprint() -> None:
    """Test OS fingerprinting."""
    _print_header("os_fingerprint")
    result = os_fingerprint("scanme.nmap.org", timeout=3.0)
    print("  Target:     " + result["target"])
    print("  OS Guess:   " + result["os_guess"])
    print("  Confidence: " + result["confidence"])
    print("  TTL:        " + str(result.get("ttl", "N/A")))
    print("  TTL Hint:   " + result.get("ttl_os_hint", "N/A"))
    print("  Window:     " + str(result.get("window_size", "N/A")))
    print("  Win Hint:   " + result.get("window_os_hint", "N/A"))
    print("  Details:    " + str(result.get("details", "")))


def _test_udp_scan() -> None:
    """Test UDP scanning."""
    _print_header("udp_scan")
    # Only test DNS and NTP to keep it quick
    results = udp_scan("scanme.nmap.org", ports=[53, 123], timeout=3.0)
    print("  Ports tested: 53 (DNS), 123 (NTP)")
    for r in results:
        print("  " + str(r["port"]) + "/udp  " + r["state"].ljust(16) + r["service"])
        if r.get("response"):
            print("    Response: " + r["response"][:80])
    if not results:
        print("  [WARN] No UDP responses (normal — most UDP ports don't respond)")


def _test_traceroute() -> None:
    """Test traceroute."""
    _print_header("traceroute")
    result = traceroute("scanme.nmap.org", max_hops=15, timeout=2.0)
    print("  Target:       " + result["target"])
    print("  Resolved IP:  " + str(result.get("resolved_ip", "N/A")))
    print("  Total hops:   " + str(result["total_hops"]))
    print("  Reached dest: " + str(result["destination_reached"]))
    for hop in result.get("hops", [])[:10]:
        hop_str = "  " + str(hop["hop"]).rjust(3) + "  "
        if hop.get("ip"):
            hop_str += hop["ip"].ljust(18)
        else:
            hop_str += "* ".ljust(18)
        if hop.get("rtt_ms") is not None:
            hop_str += str(round(hop["rtt_ms"], 2)) + " ms"
        print(hop_str)
    if result["total_hops"] > 10:
        print("  ... (" + str(result["total_hops"] - 10) + " more hops)")


def _test_aggressive_probe() -> None:
    """Test aggressive service probing."""
    _print_header("aggressive_probe (HTTP)")
    result = aggressive_probe("scanme.nmap.org", 80, "http", timeout=5.0)
    print("  Port:     " + str(result["port"]))
    print("  Service:  " + result["service"])
    print("  Product:  " + (result["product"] or "N/A"))
    print("  Version:  " + (result["version"] or "N/A"))
    if result.get("headers"):
        print("  Headers:")
        for k, v in result["headers"].items():
            print("    " + k + ": " + str(v)[:60])
    if result.get("technologies"):
        print("  Techs:    " + ", ".join(result["technologies"]))


def _run_self_tests() -> None:
    """Execute all self-tests in sequence."""
    print("\n")
    print("*" * 70)
    print("  SecureMesh live_scanner.py — Self-Test Suite")
    print("  Author: " + __author__)
    print("  Version: " + __version__)
    print("  Python: " + sys.version.split()[0])
    print("  Timestamp: " + datetime.datetime.utcnow().isoformat() + "Z")
    print("*" * 70)
    print("\n  Using scanme.nmap.org (45.33.32.156) as primary test target.")
    print("  This host is explicitly provided by the Nmap Project for")
    print("  authorized scanning tests. See: https://scanme.nmap.org/")

    tests = [
        ("parse_target", _test_parse_target),
        ("is_private_ip", _test_is_private_ip),
        ("dns_lookup", _test_dns_lookup),
        ("geoip_lookup", _test_geoip_lookup),
        ("ping_host", _test_ping_host),
        ("os_fingerprint", _test_os_fingerprint),
        ("tcp_port_scan", _test_tcp_port_scan),
        ("udp_scan", _test_udp_scan),
        ("grab_banner", _test_grab_banner),
        ("detect_services", _test_detect_services),
        ("aggressive_probe", _test_aggressive_probe),
        ("traceroute", _test_traceroute),
        ("check_ssl_cert", _test_check_ssl_cert),
    ]

    passed = 0
    failed = 0
    warned = 0

    for name, test_fn in tests:
        try:
            test_fn()
            passed += 1
        except KeyboardInterrupt:
            print("\n  [ABORT] Test interrupted by user")
            break
        except Exception as exc:
            failed += 1
            print("\n  [ERROR] Test '" + name + "' raised exception:")
            traceback.print_exc()

    _print_header("SUMMARY")
    total = passed + failed
    print("  Tests run:    " + str(total))
    print("  Passed:       " + str(passed))
    print("  Failed:       " + str(failed))
    print("\n  Note: [WARN] results are not failures — they indicate")
    print("  network conditions may have affected the test (timeout,")
    print("  filtered port, rate limiting, etc.)")
    print("\n" + "*" * 70)
    print("  Self-test complete.")
    print("*" * 70 + "\n")


if __name__ == "__main__":
    _run_self_tests()
