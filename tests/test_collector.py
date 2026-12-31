"""Tests du collecteur sans modification du système."""

import socket
from types import SimpleNamespace

import psutil

from nodex_engine.analysis import analyze_report
from nodex_engine.collector import collect_system_data
from nodex_engine.collector import disk, network, services, system_info
from nodex_engine.processing.thresholds import evaluate_thresholds


def _unavailable():
    """Simule une section dont la commande système n'est pas disponible."""
    raise OSError("indisponible")


def test_collect_cpu_info_returns_usage_and_core_count(monkeypatch):
    """Le bloc CPU contient son utilisation et le nombre de cœurs."""
    intervals = []
    monkeypatch.setattr(
        psutil,
        "cpu_percent",
        lambda interval: intervals.append(interval) or 12.5,
    )
    monkeypatch.setattr(psutil, "cpu_count", lambda logical: 4)

    cpu = system_info.collect_cpu_info()

    assert cpu["usage_percent"] == 12.5
    assert cpu["logical_cores"] == 4
    assert intervals == [0.5]
    assert "load_average" in cpu


def test_collect_memory_info_returns_capacity(monkeypatch):
    """Le bloc mémoire expose les capacités fournies par psutil."""
    memory = SimpleNamespace(
        total=1000,
        used=400,
        available=600,
        percent=40.0,
    )
    monkeypatch.setattr(psutil, "virtual_memory", lambda: memory)

    assert system_info.collect_memory_info() == {
        "total_bytes": 1000,
        "used_bytes": 400,
        "available_bytes": 600,
        "usage_percent": 40.0,
    }


def test_collect_disk_info_reports_partition_usage(monkeypatch):
    """Le disque retourne les capacités de chaque partition lisible."""
    partition = SimpleNamespace(
        device="/dev/sda1",
        mountpoint="/",
        fstype="ext4",
    )
    usage = SimpleNamespace(total=1000, used=250, free=750, percent=25.0)
    monkeypatch.setattr(psutil, "disk_partitions", lambda all: [partition])
    monkeypatch.setattr(psutil, "disk_usage", lambda mountpoint: usage)

    result = disk.collect_disk_info()

    assert result["partitions"][0]["mountpoint"] == "/"
    assert result["partitions"][0]["usage_percent"] == 25.0
    assert result["errors"] == []


def test_squashfs_partitions_do_not_create_disk_metrics_or_incidents(monkeypatch):
    """Les volumes snap squashfs ne participent pas aux métriques disque."""
    partitions = [
        SimpleNamespace(
            device=f"/dev/loop{index}",
            mountpoint=f"/snap/app/{index}",
            fstype="squashfs",
        )
        for index in range(4)
    ]
    partitions.extend(
        [
            SimpleNamespace(
                device="/dev/sda1",
                mountpoint="/",
                fstype="ext4",
            ),
            SimpleNamespace(
                device="/dev/sda2",
                mountpoint="/boot",
                fstype="ext4",
            ),
        ]
    )
    usages = {
        "/": SimpleNamespace(
            total=1000,
            used=380,
            free=620,
            percent=38.0,
        ),
        "/boot": SimpleNamespace(
            total=1000,
            used=110,
            free=890,
            percent=11.0,
        ),
    }
    usage_mountpoints = []
    monkeypatch.setattr(
        psutil,
        "disk_partitions",
        lambda all: partitions,
    )
    monkeypatch.setattr(
        psutil,
        "disk_usage",
        lambda mountpoint: usage_mountpoints.append(mountpoint)
        or usages[mountpoint],
    )

    disk_data = disk.collect_disk_info()
    timestamp = "2026-12-29T11:00:00+00:00"
    metrics = {"disk": disk_data}
    events = evaluate_thresholds(metrics, timestamp=timestamp)
    analysis = analyze_report(
        {"timestamp": timestamp, "metrics": metrics, "events": events}
    )

    assert [item["mountpoint"] for item in disk_data["partitions"]] == [
        "/",
        "/boot",
    ]
    assert usage_mountpoints == ["/", "/boot"]
    assert not any(event["type"] == "disk_almost_full" for event in events)
    assert analysis["incidents"] == []
    assert disk_data["errors"] == []


def test_collect_network_info_includes_ips_and_counters(monkeypatch):
    """Le réseau inclut les adresses IP et les octets transmis/reçus."""
    address = SimpleNamespace(family=socket.AF_INET, address="192.0.2.1")
    counters = SimpleNamespace(bytes_sent=20, bytes_recv=30)
    monkeypatch.setattr(psutil, "net_if_addrs", lambda: {"eth0": [address]})
    monkeypatch.setattr(
        psutil,
        "net_io_counters",
        lambda pernic: {"eth0": counters},
    )
    monkeypatch.setattr(
        psutil,
        "net_if_stats",
        lambda: {"eth0": SimpleNamespace(isup=True)},
    )
    monkeypatch.setattr(
        network.Path,
        "read_text",
        lambda *_args, **_kwargs: (
            "Iface Destination Gateway Flags RefCnt Use Metric Mask "
            "MTU Window IRTT\n"
            "eth0 00000000 0100020A 0003 0 0 100 0 0 0 0\n"
        ),
    )

    result = network.collect_network_info()

    assert result["interfaces"] == [
        {
            "name": "eth0",
            "ip_addresses": ["192.0.2.1"],
            "ipv4_addresses": ["192.0.2.1"],
            "mac_address": None,
            "is_up": True,
            "gateway": "10.2.0.1",
            "bytes_sent": 20,
            "bytes_received": 30,
            "errors_in": None,
            "errors_out": None,
            "drops_in": None,
            "drops_out": None,
            "packets_sent": None,
            "packets_received": None,
            "speed_mbps": None,
        }
    ]


def test_collect_services_info_parses_systemctl_output(monkeypatch):
    """Le texte de systemctl devient une liste de services structurée."""
    result = SimpleNamespace(
        returncode=0,
        stdout="ssh.service loaded active running OpenSSH server\n",
        stderr="",
    )
    monkeypatch.setattr(
        services.subprocess,
        "run",
        lambda *args, **kwargs: result,
    )

    service_data = services.collect_services_info()

    assert service_data["available"] is True
    assert service_data["items"] == [
        {
            "name": "ssh.service",
            "load_state": "loaded",
            "active_state": "active",
            "sub_state": "running",
            "description": "OpenSSH server",
        }
    ]


def test_collector_returns_json_structure_when_sections_fail(monkeypatch):
    """Une section indisponible est signalée sans interrompre les autres."""
    monkeypatch.setattr(
        system_info,
        "collect_system_info",
        _unavailable,
    )
    monkeypatch.setattr(
        system_info,
        "collect_cpu_info",
        lambda: {"usage_percent": 1},
    )
    monkeypatch.setattr(system_info, "collect_memory_info", lambda: {})
    monkeypatch.setattr(disk, "collect_disk_info", _unavailable)
    monkeypatch.setattr(network, "collect_network_info", _unavailable)
    monkeypatch.setattr(
        "nodex_engine.collector.collector.processes.collect_processes_info",
        lambda: {"items": [], "errors": []},
    )
    monkeypatch.setattr(
        "nodex_engine.collector.collector.services.collect_services_info",
        _raise_missing_systemctl,
    )

    result = collect_system_data()

    assert result["collected_at"]
    assert result["cpu"]["usage_percent"] == 1
    assert result["disk"]["partitions"] == []
    assert result["network"]["interfaces"] == []
    assert result["processes"] == []
    assert result["services"] == {"available": False, "items": []}
    assert {error["section"] for error in result["errors"]} == {
        "system",
        "disk",
        "network",
        "services",
    }


def _raise_missing_systemctl():
    """Simule l'absence de systemctl sur l'environnement de test."""
    raise FileNotFoundError("systemctl absent")
