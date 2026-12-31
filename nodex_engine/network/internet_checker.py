"""Read-only Internet and optional DNS connectivity checks."""

import socket
import shutil
import subprocess
import ipaddress

from .packet_loss_analyzer import analyze_ping_output


DEFAULT_DESTINATIONS = ("1.1.1.1", "8.8.8.8")


def ping_destination(destination, attempts=3, timeout_seconds=2):
    try:
        ipaddress.ip_address(destination)
    except ValueError:
        return {
            "destination": destination,
            "reachable": False,
            "packet_loss_percent": None,
            "latency_avg_ms": None,
            "error": "Destination Internet invalide.",
        }
    ping = shutil.which("ping")
    if ping is None:
        return {
            "destination": destination,
            "reachable": False,
            "packet_loss_percent": None,
            "latency_avg_ms": None,
            "error": "Commande ping indisponible.",
        }
    try:
        result = subprocess.run(
            [
                ping,
                "-n",
                "-c",
                str(max(1, min(attempts, 5))),
                "-W",
                str(max(1, min(timeout_seconds, 5))),
                destination,
            ],
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=max(5, attempts * (timeout_seconds + 1)),
            env={"LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return {
            "destination": destination,
            "reachable": False,
            "packet_loss_percent": None,
            "latency_avg_ms": None,
            "error": "Test Internet indisponible.",
        }
    metrics = analyze_ping_output(result.stdout)
    loss = metrics["packet_loss_percent"]
    reachable = result.returncode == 0 and (loss is None or loss < 100)
    return {
        "destination": destination,
        "reachable": reachable,
        **metrics,
        "error": None if reachable else "Destination inaccessible.",
    }


def check_internet(destinations=None, attempts=3):
    targets = (
        tuple(destinations)
        if destinations
        else DEFAULT_DESTINATIONS
    )
    return [
        ping_destination(destination, attempts=attempts)
        for destination in targets
    ]


def check_dns(hostname=None, timeout_seconds=2):
    if not hostname:
        return None
    if not isinstance(hostname, str) or len(hostname) > 253:
        return {"hostname": None, "resolved": False, "error": "Nom DNS invalide."}
    try:
        socket.setdefaulttimeout(timeout_seconds)
        addresses = socket.getaddrinfo(hostname, None)
        return {
            "hostname": hostname,
            "resolved": bool(addresses),
            "error": None if addresses else "Résolution DNS sans adresse.",
        }
    except (OSError, socket.gaierror):
        return {
            "hostname": hostname,
            "resolved": False,
            "error": "Résolution DNS indisponible.",
        }
