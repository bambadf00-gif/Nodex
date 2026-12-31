"""Read-only mapping of network connections to processes."""

import shutil
import subprocess

import psutil


def _masked_address(address):
    if not address:
        return None
    if ":" in address:
        parts = address.split(":")
        return "::" if len(parts) > 1 else address
    parts = address.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["*"])
    return "[adresse]"


def collect_connections(limit=30):
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        connections = []

    process_names = {}
    process_users = {}
    for process in psutil.process_iter(["pid", "name", "username"]):
        try:
            process_names[process.pid] = process.info.get("name")
            process_users[process.pid] = process.info.get("username")
        except (psutil.Error, OSError):
            continue

    entries = []
    active = 0
    waiting = 0
    for connection in connections[:limit * 3]:
        status = str(connection.status or "").upper()
        if status == "ESTABLISHED":
            active += 1
        elif status:
            waiting += 1
        laddr = getattr(connection, "laddr", None)
        raddr = getattr(connection, "raddr", None)
        pid = connection.pid
        entries.append(
            {
                "pid": pid,
                "process": process_names.get(pid),
                "user": process_users.get(pid),
                "protocol": "tcp" if connection.type == 1 else "udp",
                "local_address": _masked_address(laddr.ip if laddr else None),
                "local_port": laddr.port if laddr else None,
                "remote_address": _masked_address(raddr.ip if raddr else None),
                "remote_port": raddr.port if raddr else None,
                "status": status,
            }
        )
    return {
        "active_connections": active,
        "waiting_connections": waiting,
        "connections": entries[:limit],
        "total_connections": len(connections),
    }


def identify_processes(connection_summary, limit=10):
    counts = {}
    names = {}
    for connection in connection_summary.get("connections", []):
        pid = connection.get("pid")
        if not isinstance(pid, int):
            continue
        counts[pid] = counts.get(pid, 0) + 1
        names[pid] = connection.get("process")
    return [
        {
            "pid": pid,
            "process": names.get(pid),
            "connection_count": count,
        }
        for pid, count in sorted(
            counts.items(),
            key=lambda item: item[1],
            reverse=True,
        )[:limit]
    ]
