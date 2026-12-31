"""Orchestrates read-only DNS monitoring and bounded performance history."""

import os
from datetime import datetime, timezone

from .dns_config_detector import detect_dns_config
from .dns_resolver_checker import check_domains, check_dns_servers
from .dns_performance_analyzer import analyze_dns_results
from .dns_diagnostics import correlate_dns
from .dns_log_analyzer import analyze_dns_logs


class DNSMonitor:
    def __init__(self, history_limit=100, latency_threshold_ms=150.0):
        self.history_limit = max(1, history_limit)
        self.latency_threshold_ms = latency_threshold_ms
        self.history = []

    def run(self, interface=None, now=None):
        timestamp = now or datetime.now(timezone.utc)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        config = detect_dns_config(interface)
        domain_results = check_domains()
        alternative_servers = tuple(
            item.strip()
            for item in os.environ.get(
                "NODEX_DNS_ALT_SERVERS",
                "1.1.1.1,8.8.8.8",
            ).split(",")
            if item.strip()
        )
        server_results = check_dns_servers(
            tuple(config["nameservers"]) + alternative_servers,
        )
        try:
            latency_threshold = float(
                os.environ.get("NODEX_DNS_LATENCY_THRESHOLD_MS", "150")
            )
        except ValueError:
            latency_threshold = 150.0
        performance = analyze_dns_results(
            domain_results + server_results,
            latency_threshold_ms=(
                latency_threshold
                if 0 < latency_threshold <= 10000
                else self.latency_threshold_ms
            ),
        )

        journal = ""
        resolv_conf_status = {}
        log_output = config.get("resolv_conf", "")
        _ = log_output

        # Journal collection remains bounded and read-only.
        import shutil
        import subprocess
        journalctl = shutil.which("journalctl")
        if journalctl is not None:
            try:
                result = subprocess.run(
                    [
                        journalctl,
                        "--since",
                        "10 minutes ago",
                        "--no-pager",
                        "--output=short",
                        "-u",
                        "systemd-resolved",
                        "-u",
                        "NetworkManager",
                    ],
                    capture_output=True,
                    check=False,
                    shell=False,
                    text=True,
                    timeout=8,
                    env={"LANG": "C", "LC_ALL": "C"},
                )
                if result.returncode == 0:
                    journal = result.stdout
            except (OSError, subprocess.SubprocessError):
                journal = ""
        logs = analyze_dns_logs(journal)
        diagnosis = correlate_dns(
            config,
            domain_results,
            server_results,
            performance,
            logs,
        )

        measurement = {
            "timestamp": timestamp.isoformat(),
            "interface": interface,
            "configuration": {
                "nameservers": config["nameservers"],
                "search_domains": config["search_domains"],
                "manager": config["manager"],
                "resolved_active": config["resolved_active"],
            },
            "domain_results": domain_results,
            "server_results": server_results,
            "performance": performance,
            "logs": logs,
            "diagnosis": diagnosis,
        }
        self.history.append(measurement)
        del self.history[:-self.history_limit]
        return measurement
