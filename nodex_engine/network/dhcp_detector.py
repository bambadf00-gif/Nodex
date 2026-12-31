"""Read-only DHCP and network-manager data collection."""

import shutil
import subprocess
import re

from .dhcp_log_analyzer import analyze_dhcp_logs
from .dhcp_lease_analyzer import analyze_lease


_INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def _run(argv, timeout=8):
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


def detect_network_manager(interface):
    nmcli = shutil.which("nmcli")
    networkctl = shutil.which("networkctl")
    dhclient = shutil.which("dhclient")
    if nmcli is not None:
        result = _run(["nmcli", "-t", "-f", "DEVICE,STATE", "device", "status"])
        if result is not None and result.returncode == 0:
            for line in result.stdout.splitlines():
                fields = line.split(":", 1)
                if fields and fields[0] == interface:
                    return "NetworkManager"
    if networkctl is not None:
        result = _run(["networkctl", "status", interface])
        if result is not None and result.returncode == 0:
            if "networkd" in result.stdout.casefold():
                return "systemd-networkd"
    if dhclient is not None:
        result = _run(["pgrep", "-a", "dhclient"])
        if result is not None and result.returncode == 0:
            for line in result.stdout.splitlines():
                if interface in line:
                    return "dhclient"
    return "unknown"


def collect_dhcp(interface, since="10 minutes ago"):
    if not isinstance(interface, str) or not _INTERFACE.fullmatch(interface):
        return {"interface": interface, "error": "Nom d'interface invalide."}

    ip_addr = _run(["ip", "-4", "addr", "show", "dev", interface])
    ip_route = _run(["ip", "route", "show", "dev", interface])
    ip_link = _run(["ip", "link", "show", "dev", interface])
    nm_status = _run(["nmcli", "device", "status"])
    nm_show = _run(["nmcli", "device", "show", interface])
    networkctl = _run(["networkctl", "status", interface])
    journal = _run([
        "journalctl",
        "--since",
        since,
        "--no-pager",
        "--output=short",
        "-u",
        "NetworkManager",
        "-u",
        "systemd-networkd",
        "-u",
        "dhclient",
    ])

    outputs = {
        "ip_addr": ip_addr.stdout if ip_addr is not None else "",
        "ip_route": ip_route.stdout if ip_route is not None else "",
        "ip_link": ip_link.stdout if ip_link is not None else "",
        "nm_status": nm_status.stdout if nm_status is not None else "",
        "nm_show": nm_show.stdout if nm_show is not None else "",
        "networkctl": networkctl.stdout if networkctl is not None else "",
        "journal": journal.stdout if journal is not None else "",
    }
    manager = detect_network_manager(interface)
    log_analysis = analyze_dhcp_logs(outputs["journal"])
    lease = analyze_lease(
        "\n".join(
            (
                outputs["nm_show"],
                outputs["networkctl"],
            )
        )
    )
    dns = [
        line
        for line in outputs["nm_show"].splitlines()
        if "IP4.DNS" in line
        and "IP4.DNS[0]" in line
    ]
    return {
        "interface": interface,
        "manager": manager,
        "addresses": outputs["ip_addr"],
        "routes": outputs["ip_route"],
        "link": outputs["ip_link"],
        "dns_configured": bool(dns),
        "lease": lease,
        "log": log_analysis,
    }
