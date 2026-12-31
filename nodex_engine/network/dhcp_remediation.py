"""Policy-only DHCP remediation proposals and fixed command execution."""

import os
import re
import shutil
import subprocess


_INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def interface_allowlist():
    configured = os.environ.get("NODEX_DHCP_RENEW_INTERFACES", "")
    if not configured:
        try:
            configured = open(
                "/etc/nodex/dhcp_renew_interfaces",
                encoding="utf-8",
            ).read()
        except OSError:
            configured = ""
    api_interface = os.environ.get("NODEX_API_INTERFACE", "").strip()
    if not api_interface:
        try:
            api_interface = open(
                "/etc/nodex/api_interface",
                encoding="utf-8",
            ).read().strip()
        except OSError:
            api_interface = ""
    return [
        name
        for name in (item.strip() for item in configured.split(","))
        if name
        and _INTERFACE.fullmatch(name)
        and name != api_interface
        and name != "lo"
    ]


def renewal_allowed(interface):
    return (
        isinstance(interface, str)
        and _INTERFACE.fullmatch(interface)
        and interface in interface_allowlist()
    )


def renewal_command(interface):
    if not renewal_allowed(interface):
        return None
    return f"sudo -n /usr/bin/nmcli device reapply {interface}"


def execute_dhcp_renewal(interface, timeout=30):
    if not renewal_allowed(interface):
        return "failed", "Renouvellement DHCP interdit pour cette interface."
    nmcli = shutil.which("nmcli")
    if nmcli is None:
        return "failed", "NetworkManager indisponible; renouvellement non exécuté."
    try:
        result = subprocess.run(
            [nmcli, "device", "reapply", interface],
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=timeout,
            env={"LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return "failed", "Renouvellement DHCP impossible; aucune confirmation."
    if result.returncode != 0:
        return "failed", "Renouvellement DHCP refusé par NetworkManager."
    return "success", "Renouvellement DHCP demandé."
