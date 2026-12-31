"""Orchestrates read-only network connectivity diagnostics."""

import os
from datetime import datetime, timezone

from .interface_detector import detect_interfaces
from .gateway_checker import ping_gateway
from .internet_checker import check_dns, check_internet
from .network_diagnostics import correlate
from .dhcp_detector import collect_dhcp
from .dhcp_diagnostics import correlate_dhcp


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
        if interface["name"] == "lo":
            continue
        dhcp = collect_dhcp(interface["name"])
        dhcp_diagnosis = correlate_dhcp(dhcp)
        dhcp_issue = dhcp_diagnosis["priority"] != "P4"
        if dhcp_issue:
            diagnoses.append(
                {
                    "interface": interface,
                    "gateway": {
                        "gateway": dhcp_diagnosis["gateway"],
                        "reachable": False if dhcp_diagnosis["gateway"] is None else None,
                        "packet_loss_percent": None,
                        "latency_avg_ms": None,
                    },
                    "internet": internet_results,
                    "dns": {
                        "hostname": None,
                        "resolved": dhcp_diagnosis["dns_configured"],
                        "error": None if dhcp_diagnosis["dns_configured"] else "DNS absent.",
                    },
                    "priority": dhcp_diagnosis["priority"],
                    "cause": dhcp_diagnosis["cause"],
                    "confidence": dhcp_diagnosis["confidence"],
                    "solution": dhcp_diagnosis["solution"],
                    "timestamp": timestamp.isoformat(),
                    "kind": "dhcp",
                    "dhcp": dhcp_diagnosis,
                }
            )
    return {
        "timestamp": timestamp.isoformat(),
        "interfaces": interfaces,
        "diagnoses": diagnoses,
    }
