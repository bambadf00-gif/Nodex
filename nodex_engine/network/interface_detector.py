"""Read-only detection of local network interfaces."""

import re
import shutil
import subprocess
import json


_INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def _run(argv, timeout=5):
    executable = shutil.which(argv[0])
    if executable is None:
        return None
    return subprocess.run(
        [executable, *argv[1:]],
        capture_output=True,
        check=False,
        shell=False,
        text=True,
        timeout=timeout,
        env={"LANG": "C", "LC_ALL": "C"},
    )


def detect_interfaces(network_report):
    if not isinstance(network_report, dict):
        return []
    interfaces = network_report.get("interfaces")
    if not isinstance(interfaces, list):
        return []

    results = []
    ip_details = {}
    ip_result = _run(["ip", "-j", "addr", "show"])
    if ip_result is not None and ip_result.returncode == 0:
        try:
            for item in json.loads(ip_result.stdout):
                name = item.get("ifname")
                if not isinstance(name, str):
                    continue
                ipv4 = [
                    address.get("local")
                    for address in item.get("addr_info", [])
                    if address.get("family") == "inet"
                    and isinstance(address.get("local"), str)
                ]
                ip_details[name] = {
                    "is_up": item.get("operstate") == "UP",
                    "mac_address": item.get("address"),
                    "ipv4": ipv4,
                }
        except (json.JSONDecodeError, AttributeError, TypeError):
            pass

    nmcli_states = {}
    nmcli = shutil.which("nmcli")
    if nmcli is not None:
        try:
            nmcli_result = subprocess.run(
                [nmcli, "-t", "-f", "DEVICE,STATE", "device", "status"],
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=5,
                env={"LANG": "C", "LC_ALL": "C"},
            )
            if nmcli_result.returncode == 0:
                for line in nmcli_result.stdout.splitlines():
                    fields = line.split(":", 1)
                    if len(fields) == 2:
                        nmcli_states[fields[0]] = fields[1].casefold() not in (
                            "disconnected",
                            "unavailable",
                        )
        except (OSError, subprocess.SubprocessError):
            pass

    for item in interfaces:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not _INTERFACE.fullmatch(name):
            continue
        ipv4 = [
            address
            for address in (item.get("ipv4_addresses") or [])
            if isinstance(address, str) and address
        ]
        detail = ip_details.get(name, {})
        if detail.get("ipv4"):
            ipv4 = detail["ipv4"]
        is_up = item.get("is_up")
        if name in nmcli_states:
            is_up = nmcli_states[name]
        elif detail.get("is_up") is not None:
            is_up = detail["is_up"]
        mac_address = item.get("mac_address") or detail.get("mac_address")
        results.append(
            {
                "name": name,
                "is_up": is_up,
                "ipv4": ipv4,
                "mac_address": mac_address,
                "gateway": item.get("gateway"),
                "errors_in": item.get("errors_in"),
                "errors_out": item.get("errors_out"),
                "drops_in": item.get("drops_in"),
                "drops_out": item.get("drops_out"),
            }
        )
    return results
