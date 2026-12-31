"""Analyze DHCP lease fields from NetworkManager or networkctl text."""

import re


_EXPIRY = re.compile(
    r"(lease|lease.*expires?|expires?|valid.*until|expiration)"
    r".*(expired|expir|until)",
    re.I,
)


def analyze_lease(text):
    text = text or ""
    lower = text.casefold()
    expired = "lease expired" in lower or "lease-expired" in lower
    expired = expired or bool(_EXPIRY.search(text) and "expired" in lower)
    renewal_failed = any(
        marker in lower
        for marker in (
            "renewal failed",
            "failed to renew",
            "renew failed",
            "renewal unsuccessful",
        )
    )
    server = None
    for line in text.splitlines():
        line_lower = line.casefold()
        if "dhcp server" in line_lower or "dhcp4.server" in line_lower:
            fields = line.replace("=", " ").replace(":", " ").split()
            for field in fields:
                parts = field.strip("[];,")
                if _is_ipv4(parts):
                    server = parts
                    break
    return {
        "expired": expired,
        "renewal_failed": renewal_failed,
        "server": server,
        "lease_text_available": bool(text.strip()),
    }


def _is_ipv4(value):
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False
