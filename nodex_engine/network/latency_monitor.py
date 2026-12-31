"""Strictly bounded ICMP and optional MTR latency monitoring."""

import os
import shutil
import subprocess

from .packet_loss_analyzer import analyze_ping_output


def measure_latency(destinations=None, attempts=3, timeout_seconds=2):
    configured = os.environ.get("NODEX_NETWORK_DESTINATIONS", "")
    targets = (
        tuple(item.strip() for item in configured.split(",") if item.strip())
        if configured
        else tuple(destinations or ("1.1.1.1", "8.8.8.8"))
    )
    ping = shutil.which("ping")
    if ping is None:
        return []
    results = []
    for destination in targets[:3]:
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
            metrics = analyze_ping_output(result.stdout)
            results.append(
                {
                    "destination": destination,
                    "reachable": result.returncode == 0,
                    **metrics,
                }
            )
        except (OSError, subprocess.SubprocessError):
            results.append(
                {
                    "destination": destination,
                    "reachable": False,
                    "packet_loss_percent": None,
                    "latency_avg_ms": None,
                }
            )
    return results


def run_mtr(destination="1.1.1.1"):
    mtr = shutil.which("mtr")
    if mtr is None:
        return None
    try:
        result = subprocess.run(
            [mtr, "-r", "-n", "-c", "3", destination],
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=20,
            env={"LANG": "C", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout[-4000:]
