"""Read-only gateway reachability checks."""

import shutil
import subprocess
import ipaddress

from .packet_loss_analyzer import analyze_ping_output


def ping_gateway(gateway, attempts=3, timeout_seconds=2):
    if not isinstance(gateway, str) or not gateway:
        return {
            "reachable": False,
            "packet_loss_percent": None,
            "latency_avg_ms": None,
            "error": "Passerelle absente.",
        }
    try:
        ipaddress.ip_address(gateway)
    except ValueError:
        return {
            "gateway": gateway,
            "reachable": False,
            "packet_loss_percent": None,
            "latency_avg_ms": None,
            "error": "Passerelle invalide.",
        }
    ping = shutil.which("ping")
    if ping is None:
        return {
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
                gateway,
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
            "reachable": False,
            "packet_loss_percent": None,
            "latency_avg_ms": None,
            "error": "Test de passerelle indisponible.",
        }
    metrics = analyze_ping_output(result.stdout)
    loss = metrics["packet_loss_percent"]
    reachable = result.returncode == 0 and (loss is None or loss < 100)
    return {
        "gateway": gateway,
        "reachable": reachable,
        **metrics,
        "error": None if reachable else "Passerelle inaccessible ou instable.",
    }
