"""Small packet-loss and latency parser for fixed ping output."""

import re


_LOSS = re.compile(r"(?P<loss>\d+(?:\.\d+)?)%\s*packet\s*loss", re.I)
_LOSS_ALT = re.compile(r"(?P<loss>\d+(?:\.\d+)?)%\s+loss", re.I)
_RTT = re.compile(
    r"(?:rtt|round-trip)[^=]*=\s*"
    r"(?:\d+(?:\.\d+)*/)?(?P<avg>\d+(?:\.\d+)*)/",
    re.I,
)


def analyze_ping_output(output):
    text = output or ""
    loss_match = _LOSS.search(text) or _LOSS_ALT.search(text)
    rtt_match = _RTT.search(text)
    packet_loss = (
        float(loss_match.group("loss"))
        if loss_match
        else None
    )
    latency = (
        float(rtt_match.group("avg"))
        if rtt_match
        else None
    )
    return {
        "packet_loss_percent": packet_loss,
        "latency_avg_ms": latency,
    }
