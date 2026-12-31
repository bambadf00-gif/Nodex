"""Parse bounded DNS and resolver journal evidence."""

import re


_PATTERNS = {
    "timeout": re.compile(r"(DNS.*timeout|timeout.*DNS|resolv.*timeout|query.*timed out)", re.I),
    "servfail": re.compile(r"\b(SERVFAIL|server failure)\b", re.I),
    "nxdomain": re.compile(r"\bNXDOMAIN\b", re.I),
    "refused": re.compile(r"\bREFUSED\b", re.I),
    "resolver_communication": re.compile(r"(resolver.*(fail|unreachable|no (server|reply))|communication.*DNS|DNS.*communication)", re.I),
    "networkmanager": re.compile(r"(NetworkManager.*DNS|DNS.*NetworkManager)", re.I),
    "resolved_error": re.compile(r"(systemd-resolved.*(fail|error)|resolved.*(fail|error))", re.I),
    "restart": re.compile(r"(systemd-resolved|NetworkManager).*(restart|started|stopped)", re.I),
}


def analyze_dns_logs(output, limit=40):
    lines = [
        line.strip()
        for line in (output or "").splitlines()
        if line.strip()
    ][-limit:]
    events = {}
    relevant = []
    for line in lines:
        matched = []
        for name, pattern in _PATTERNS.items():
            if pattern.search(line):
                matched.append(name)
        if matched:
            relevant.append(line[:500])
        for name in matched:
            events[name] = events.get(name, 0) + 1
    return {
        "events": events,
        "relevant_lines": relevant[-limit:],
    }
