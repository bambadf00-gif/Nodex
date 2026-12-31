"""Monitors interface bandwidth and network performance over bounded history."""

import os
import time
from datetime import datetime, timezone

from .bandwidth_analyzer import calculate_bandwidth
from .traffic_analyzer import classify_traffic
from .latency_monitor import measure_latency, run_mtr
from .packet_loss_monitor import summarize_packet_loss
from .process_network_analyzer import collect_connections
from .performance_diagnostics import diagnose_performance


def _threshold_float(name, default):
    try:
        value = float(os.environ.get(name, str(default)))
        return value if 0 <= value <= 100000 else default
    except ValueError:
        return default


class PerformanceMonitor:
    def __init__(self, history_limit=100):
        self.history_limit = max(1, history_limit)
        self.samples = {}
        self.history = []
        self.saturation_streak = {}

    def thresholds(self):
        return {
            "rx_threshold_percent": _threshold_float(
                "NODEX_NETWORK_RX_THRESHOLD_PERCENT",
                80,
            ),
            "tx_threshold_percent": _threshold_float(
                "NODEX_NETWORK_TX_THRESHOLD_PERCENT",
                80,
            ),
            "latency_threshold_ms": _threshold_float(
                "NODEX_NETWORK_LATENCY_THRESHOLD_MS",
                150,
            ),
            "loss_threshold_percent": _threshold_float(
                "NODEX_NETWORK_LOSS_THRESHOLD_PERCENT",
                10,
            ),
            "connection_threshold": int(
                max(
                    1,
                    min(
                        10000,
                        _threshold_float(
                            "NODEX_NETWORK_CONNECTION_THRESHOLD",
                            500,
                        ),
                    ),
                )
            ),
        }

    def run(self, network_report, now=None):
        timestamp = now or datetime.now(timezone.utc)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        timestamp_text = timestamp.isoformat()
        network = (
            network_report.get("network")
            if isinstance(network_report, dict)
            else None
        )
        interfaces = (
            network.get("interfaces")
            if isinstance(network, dict)
            and isinstance(network.get("interfaces"), list)
            else []
        )

        threshold_values = self.thresholds()
        diagnoses = []
        measurements = []
        for current in interfaces:
            if not isinstance(current, dict):
                continue
            name = current.get("name")
            if not isinstance(name, str):
                continue
            previous = self.samples.get(name)
            now_mono = time.monotonic()
            elapsed = (
                now_mono - previous["_timestamp"]
                if previous
                else 0
            )
            bandwidth = (
                calculate_bandwidth(previous, current, elapsed)
                if previous
                else {
                    "rx_bps": 0,
                    "tx_bps": 0,
                    "rx_percent": None,
                    "tx_percent": None,
                }
            )
            packet_counters = summarize_packet_loss(previous, current)
            findings = classify_traffic(
                bandwidth,
                packet_counters,
                packet_counters,
                rx_threshold_percent=threshold_values["rx_threshold_percent"],
                tx_threshold_percent=threshold_values["tx_threshold_percent"],
            )
            latency_results = measure_latency()
            connection_summary = collect_connections()

            saturated = (
                (
                    bandwidth.get("rx_percent") is not None
                    and bandwidth["rx_percent"] >= threshold_values["rx_threshold_percent"]
                )
                or (
                    bandwidth.get("tx_percent") is not None
                    and bandwidth["tx_percent"] >= threshold_values["tx_threshold_percent"]
                )
            )
            streak = (
                self.saturation_streak.get(name, 0) + 1
                if saturated
                else 0
            )
            self.saturation_streak[name] = streak

            diagnosis = diagnose_performance(
                name,
                bandwidth,
                findings,
                latency_results,
                packet_counters,
                connection_summary,
                streak,
                threshold_values,
            )
            measurement = {
                "timestamp": timestamp_text,
                "interface": name,
                "is_up": current.get("is_up"),
                "speed_mbps": current.get("speed_mbps"),
                "bandwidth": bandwidth,
                "latency": latency_results,
                "packet_counters": packet_counters,
                "connections": {
                    "active": connection_summary.get("active_connections"),
                    "waiting": connection_summary.get("waiting_connections"),
                    "total": connection_summary.get("total_connections"),
                },
                "processes": (
                    diagnosis.get("processes", [])
                    if diagnosis
                    else []
                ),
                "findings": findings,
            }
            measurements.append(measurement)

            if diagnosis:
                diagnoses.append(
                    {
                        "incident_id": f"network-performance-{name}",
                        "interface": {
                            "name": name,
                            "ipv4": current.get("ipv4_addresses") or [],
                            "mac_address": current.get("mac_address"),
                            "is_up": current.get("is_up"),
                            "gateway": current.get("gateway"),
                        },
                        "gateway": {},
                        "internet": [],
                        "dns": None,
                        "priority": diagnosis["priority"],
                        "cause": diagnosis["cause"],
                        "confidence": diagnosis["confidence"],
                        "solution": diagnosis["solution"],
                        "timestamp": timestamp_text,
                        "kind": "performance",
                        "performance": measurement,
                    }
                )

            stored = dict(current)
            stored["_timestamp"] = now_mono
            self.samples[name] = stored

        record = {
            "timestamp": timestamp_text,
            "interfaces": measurements,
            "mtr": run_mtr(),
        }
        self.history.append(record)
        del self.history[:-self.history_limit]
        return {
            "timestamp": timestamp_text,
            "diagnoses": diagnoses,
            "measurements": measurements,
        }
