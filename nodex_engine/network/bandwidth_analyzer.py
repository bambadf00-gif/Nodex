"""Compute interface throughput and sustained utilization from counter samples."""


def calculate_bandwidth(previous, current, elapsed_seconds):
    if elapsed_seconds <= 0:
        return {
            "rx_bps": 0,
            "tx_bps": 0,
            "rx_percent": None,
            "tx_percent": None,
        }

    rx_delta = max(
        0,
        (current.get("bytes_received") or 0)
        - (previous.get("bytes_received") or 0),
    )
    tx_delta = max(
        0,
        (current.get("bytes_sent") or 0)
        - (previous.get("bytes_sent") or 0),
    )
    rx_bps = round(rx_delta * 8 / elapsed_seconds, 2)
    tx_bps = round(tx_delta * 8 / elapsed_seconds, 2)
    speed_mbps = current.get("speed_mbps")
    speed_bps = (
        speed_mbps * 1_000_000
        if isinstance(speed_mbps, (int, float)) and speed_mbps > 0
        else None
    )
    return {
        "rx_bps": rx_bps,
        "tx_bps": tx_bps,
        "rx_percent": (
            round(rx_bps / speed_bps * 100, 2)
            if speed_bps
            else None
        ),
        "tx_percent": (
            round(tx_bps / speed_bps * 100, 2)
            if speed_bps
            else None
        ),
    }
