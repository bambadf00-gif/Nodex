"""Detect likely IPv4 conflicts from bounded journal evidence."""


def detect_ip_conflict(log_lines):
    evidence = []
    for line in log_lines or []:
        lower = line.casefold()
        if any(marker in lower for marker in (
            "duplicate address",
            "ip conflict",
            "address already in use",
            "duplicate ip",
            "conflict detected",
            "already in use",
        )):
            evidence.append(line[:500])
    return {
        "suspected": bool(evidence),
        "evidence": evidence[:20],
    }
