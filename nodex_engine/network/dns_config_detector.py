"""Read-only DNS configuration detection."""

import shutil
import subprocess
from pathlib import Path


def _run_sequence(argv, timeout=8):
    executable = shutil.which(argv[0])
    if executable is None:
        return None
    try:
        return subprocess.run(
            [executable, *argv[1:]],
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=timeout,
            env={"LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None


def detect_dns_config(interface=None):
    resolv_conf = ""
    try:
        resolv_conf = Path("/etc/resolv.conf").read_text(
            encoding="utf-8",
            errors="replace",
        )[:4000]
    except OSError:
        pass

    nameservers = []
    search_domains = []
    options = []
    for line in resolv_conf.splitlines():
        fields = line.strip().split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            nameservers.append(fields[1])
        elif len(fields) >= 2 and fields[0] == "search":
            search_domains.extend(fields[1:])
        elif len(fields) >= 2 and fields[0] == "options":
            options.extend(fields[1:])

    status = _run_sequence(["resolvectl", "status"])
    stats = _run_sequence(["resolvectl", "statistics"])
    nm_show = (
        _run_sequence(["nmcli", "device", "show", interface])
        if interface
        else None
    )
    resolved_status = _run_sequence(
        ["systemctl", "status", "systemd-resolved", "--no-pager"]
    )

    nm_dns = []
    if nm_show is not None:
        for line in nm_show.stdout.splitlines():
            if "IP4.DNS" in line:
                fields = line.split(":", 1)
                if len(fields) == 2:
                    value = fields[1].strip()
                    if value:
                        nm_dns.append(value)

    resolved_active = None
    if resolved_status is not None:
        resolved_active = (
            resolved_status.returncode == 0
            and "active (running)" in resolved_status.stdout
        )

    return {
        "interface": interface,
        "nameservers": sorted(set(nameservers + nm_dns)),
        "search_domains": search_domains,
        "options": options,
        "resolv_conf": resolv_conf,
        "resolvectl_status": status.stdout if status is not None else "",
        "resolvectl_statistics": stats.stdout if stats is not None else "",
        "networkmanager": nm_show.stdout if nm_show is not None else "",
        "resolved_active": resolved_active,
        "manager": (
            "systemd-resolved"
            if "127.0.0.53" in nameservers
            else "NetworkManager"
            if nm_dns
            else "unknown"
        ),
    }
