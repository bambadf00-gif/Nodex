"""Orchestrates read-only network connectivity diagnostics."""

import os
from datetime import datetime, timezone

from .interface_detector import detect_interfaces
from .gateway_checker import ping_gateway
from .internet_checker import check_dns, check_internet
from .network_diagnostics import correlate


def _destinations():
    configured = os.environ.get("NODEX_NETWORK_DESTINATIONS", "")
    if configured:
        destinations = tuple(
            item.strip()
            for item in configured.split(",")
            if item.strip()
        )
        if destinations:
            return destinations
    return ("1.1.1.1", "8.8.8.8")


def run_network_diagnostics(network_report, now=None):
    interfaces = detect_interfaces(network_report)
    internet_results = check_internet(_destinations())
    dns_result = check_dns(os.environ.get("NODEX_NETWORK_DNS_HOST", "").strip() or None)
    timestamp = now or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    diagnoses = []
    for interface in interfaces:
        gateway_result = ping_gateway(interface["gateway"])
        diagnosis = correlate(
            interface,
            gateway_result,
            internet_results,
            dns_result,
        )
        diagnoses.append(
            {
                "interface": interface,
                "gateway": gateway_result,
                "internet": internet_results,
                "dns": dns_result,
                **diagnosis,
                "timestamp": timestamp.isoformat(),
            }
        )
    return {
        "timestamp": timestamp.isoformat(),
        "interfaces": interfaces,
        "diagnoses": diagnoses,
    }
