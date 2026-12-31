"""Classify traffic and interface counter anomalies."""


def classify_traffic(
    bandwidth,
    packet_delta,
    error_delta,
    rx_threshold_percent=80,
    tx_threshold_percent=80,
    sudden_rx_threshold_percent=300,
    sudden_tx_threshold_percent=300,
    previous_bandwidth=None,
):
    rx_percent = bandwidth.get("rx_percent")
    tx_percent = bandwidth.get("tx_percent")
    rx_bps = bandwidth.get("rx_bps") or 0
    tx_bps = bandwidth.get("tx_bps") or 0
    findings = []

    if rx_percent is not None and rx_percent >= rx_threshold_percent:
        findings.append("rx_saturation")
    if tx_percent is not None and tx_percent >= tx_threshold_percent:
        findings.append("tx_saturation")

    if previous_bandwidth:
        previous_rx = previous_bandwidth.get("rx_bps") or 0
        previous_tx = previous_bandwidth.get("tx_bps") or 0
        if previous_rx > 0 and rx_bps / previous_rx >= sudden_rx_threshold_percent / 100:
            findings.append("rx_spike")
        if previous_tx > 0 and tx_bps / previous_tx >= sudden_tx_threshold_percent / 100:
            findings.append("tx_spike")

    rx_errors = error_delta.get("errors_in", 0)
    tx_errors = error_delta.get("errors_out", 0)
    rx_drops = packet_delta.get("drops_in", 0)
    tx_drops = packet_delta.get("drops_out", 0)
    if rx_errors > 0 or tx_errors > 0:
        findings.append("interface_errors")
    if rx_drops > 0 or tx_drops > 0:
        findings.append("interface_drops")
    return sorted(set(findings))
