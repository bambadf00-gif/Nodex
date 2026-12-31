"""Combine network performance measurements into one diagnosis."""

from .network_congestion_detector import detect_congestion
from .process_network_analyzer import identify_processes


def diagnose_performance(
    interface,
    bandwidth,
    traffic_findings,
    latency_results,
    packet_counters,
    connection_summary,
    consecutive_saturation,
    thresholds,
):
    process_summary = identify_processes(connection_summary)
    diagnosis = detect_congestion(
        interface,
        bandwidth,
        traffic_findings,
        latency_results,
        connection_summary,
        consecutive_saturation=consecutive_saturation,
        rx_threshold_percent=thresholds["rx_threshold_percent"],
        tx_threshold_percent=thresholds["tx_threshold_percent"],
        latency_threshold_ms=thresholds["latency_threshold_ms"],
        loss_threshold_percent=thresholds["loss_threshold_percent"],
        connection_threshold=thresholds["connection_threshold"],
    )
    if diagnosis is None:
        return None
    return {
        "priority": diagnosis["priority"],
        "cause": diagnosis["cause"],
        "confidence": diagnosis["confidence"],
        "solution": diagnosis["solution"],
        "bandwidth": bandwidth,
        "processes": process_summary,
        "connections": {
            "active": connection_summary.get("active_connections"),
            "waiting": connection_summary.get("waiting_connections"),
            "total": connection_summary.get("total_connections"),
        },
        "latency": latency_results,
        "packet_counters": packet_counters,
        "findings": traffic_findings,
    }
