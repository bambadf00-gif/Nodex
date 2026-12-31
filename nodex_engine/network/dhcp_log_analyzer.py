"""Parse bounded DHCP journal text without executing shell pipelines."""

import re


_PATTERNS = {
    "discover": re.compile(r"\bDHCPDISCOVER\b", re.I),
    "offer": re.compile(r"\bDHCPOFFER\b", re.I),
    "request": re.compile(r"\bDHCPREQUEST\b", re.I),
    "ack": re.compile(r"\bDHCPACK\b", re.I),
    "nak": re.compile(r"\bDHCPNAK\b", re.I),
    "timeout": re.compile(r"(DHCP|lease).*(timeout|timed out)|timed out.*DHCP", re.I),
    "expired": re.compile(r"(lease.*expired|expired.*lease)", re.I),
    "renewal_failed": re.compile(r"(renew.*fail|fail.*renew|renewal.*fail)", re.I),
    "server_unreachable": re.compile(r"(DHCP.*(unreachable|no (server|reply)|failed)|no DHCPOFFER)", re.I),
    "conflict": re.compile(r"(IP.*conflict|duplicate.*IP|address.*already.*use|conflict.*address)", re.I),
}
_SERVER_IP = re.compile(
    r"\b(?:DHCP server|server|from)\s*[:=]?\s*"
    r"(?:\[)?(\d{1,3}(?:\.\d{1,3}){3})(?:\])?",
    re.I,
)
_BOUNDED_IP = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")


def analyze_dhcp_logs(output, limit=40):
    lines = [
        line.strip()
        for line in (output or "").splitlines()
        if line.strip()
    ][-limit:]
    events = {}
    relevant = []
    servers = set()
    for line in lines:
        matched = []
        for name, pattern in _PATTERNS.items():
            if pattern.search(line):
                matched.append(name)
        if matched:
            relevant.append(line[:500])
        for server in _SERVER_IP.findall(line):
            servers.add(server)
        for ip in _BOUNDED_IP.findall(line):
            if ip.startswith(("0.", "255.", "127.", "169.254")):
                continue
            if any(marker in line.upper() for marker in ("SERVER", "DHCPOFFER", "DHCPACK")):
                servers.add(ip)
        for name in matched:
            events[name] = events.get(name, 0) + 1
    return {
        "events": events,
        "relevant_lines": relevant[-limit:],
        "servers": sorted(servers),
    }
