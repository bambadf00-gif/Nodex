"""Tests mocked of the read-only network connectivity monitor."""

from nodex_engine.network.interface_detector import detect_interfaces
from nodex_engine.network.network_diagnostics import correlate
from nodex_engine.network.network_incident_manager import NetworkIncidentManager
from nodex_engine.network.packet_loss_analyzer import analyze_ping_output
from nodex_engine.network.dhcp_diagnostics import correlate_dhcp
from nodex_engine.network.dhcp_log_analyzer import analyze_dhcp_logs
from nodex_engine.network.dhcp_lease_analyzer import analyze_lease
from nodex_engine.network.dhcp_remediation import interface_allowlist, renewal_allowed


def interface(name="eth0", is_up=True, ipv4=None, mac="00:11:22:33:44:55", gateway="192.0.2.1"):
    return {
        "name": name,
        "is_up": is_up,
        "ipv4": ipv4 if ipv4 is not None else ["192.0.2.10"],
        "mac_address": mac,
        "gateway": gateway,
    }


def gateway(reachable=True, loss=0.0, latency=10.0):
    return {
        "gateway": "192.0.2.1",
        "reachable": reachable,
        "packet_loss_percent": loss,
        "latency_avg_ms": latency,
    }


def internet(reachable=True, loss=0.0, latency=20.0):
    return [
        {
            "destination": "1.1.1.1",
            "reachable": reachable,
            "packet_loss_percent": loss,
            "latency_avg_ms": latency,
        },
        {
            "destination": "8.8.8.8",
            "reachable": reachable,
            "packet_loss_percent": loss,
            "latency_avg_ms": latency,
        },
    ]


def test_normal_internet_connectivity(monkeypatch):
    result = correlate(interface(), gateway(), internet())
    assert result["priority"] == "P4"
    assert "Aucune panne majeure" in result["cause"]


def test_interface_disabled():
    result = correlate(interface(is_up=False), gateway(False), internet(False))
    assert result["priority"] == "P2"
    assert "désactivée" in result["cause"]


def test_ipv4_absent():
    result = correlate(interface(ipv4=[]), gateway(), internet())
    assert result["priority"] == "P2"
    assert "IPv4" in result["cause"]


def test_gateway_absent():
    result = correlate(interface(gateway=None), gateway(reachable=False), internet(False))
    assert result["priority"] == "P2"
    assert "passerelle" in result["cause"].lower()


def test_gateway_inaccessible():
    result = correlate(interface(), gateway(reachable=False), internet(False))
    assert result["priority"] == "P2"
    assert "Passerelle inaccessible" in result["cause"]


def test_internet_inaccessible():
    result = correlate(interface(), gateway(), internet(False))
    assert result["priority"] == "P2"
    assert "Internet" in result["cause"]


def test_packet_loss():
    result = correlate(interface(), gateway(), internet(loss=25.0))
    assert result["priority"] == "P3"
    assert "Pertes de paquets" in result["cause"]


def test_excessive_latency():
    result = correlate(interface(), gateway(), internet(latency=300.0))
    assert result["priority"] == "P3"
    assert "Latence" in result["cause"]


def test_intermittent_internet():
    results = internet(True)
    results[1]["reachable"] = False
    results[1]["packet_loss_percent"] = 50.0
    result = correlate(interface(), gateway(), results)
    assert result["priority"] == "P3"
    assert "intermittente" in result["cause"]


def test_dns_problem_is_distinguished_from_ip_connectivity():
    dns = {"hostname": "example.invalid", "resolved": False, "error": "DNS indisponible"}
    result = correlate(interface(), gateway(), internet(), dns)
    assert result["priority"] == "P3"
    assert "DNS" in result["cause"]


def test_loopback_down_is_critical():
    result = correlate(interface(name="lo", is_up=False, ipv4=[]), gateway(), internet(False))
    assert result["priority"] == "P1"
    assert "Loopback" in result["cause"]


def test_packet_parser():
    parsed = analyze_ping_output(
        "3 packets transmitted, 2 received, 33.3333% packet loss\n"
        "rtt min/avg/max/mdev = 10.0/25.0/40.0/5.0 ms"
    )
    assert parsed["packet_loss_percent"] == 33.3333
    assert parsed["latency_avg_ms"] == 25.0


def test_interface_detector_uses_validated_names():
    detected = detect_interfaces(
        {
            "interfaces": [
                {"name": "eth0", "ipv4_addresses": ["192.0.2.10"], "is_up": True},
                {"name": "eth0;id", "ipv4_addresses": [], "is_up": False},
            ]
        }
    )
    assert [item["name"] for item in detected] == ["eth0"]


def test_manager_deduplicates_updates_and_closes_recovery():
    manager = NetworkIncidentManager(history_limit=100)
    diagnostics = {
        "diagnoses": [
            {
                "interface": interface(),
                "gateway": gateway(reachable=False),
                "internet": internet(False),
                "dns": None,
                "priority": "P2",
                "cause": "Passerelle inaccessible.",
                "confidence": "medium",
                "solution": "Vérifier la passerelle.",
            }
        ]
    }
    first = manager.update(diagnostics)
    second = manager.update(diagnostics)
    assert len(first["alerts"]) == 1
    assert second["alerts"][0]["count"] == 2

    recovered = manager.update(
        {
            "diagnoses": [
                {
                    "interface": interface(),
                    "gateway": gateway(),
                    "internet": internet(),
                    "dns": None,
                    "priority": "P4",
                    "cause": "Aucune panne majeure observée.",
                    "confidence": "high",
                    "solution": "Continuer la surveillance.",
                }
            ]
        }
    )
    assert recovered["resolved"]
    assert manager.active == {}
    assert recovered["history"][-1]["status"] == "resolved"


def _dhcp(interface="eth0", addresses="3: eth0 inet 192.0.2.20/24", routes="default via 192.0.2.1 dev eth0", dns=True, lease=None, log=None, link="3: eth0: <UP>"):
    return {
        "interface": interface,
        "manager": "NetworkManager",
        "addresses": addresses,
        "routes": routes,
        "link": link,
        "dns_configured": dns,
        "lease": lease or {
            "expired": False,
            "renewal_failed": False,
            "server": "192.0.2.1",
            "lease_text_available": True,
        },
        "log": log or {
            "events": {},
            "relevant_lines": [],
            "servers": ["192.0.2.1"],
        },
    }


def test_dhcp_functional():
    result = correlate_dhcp(_dhcp())
    assert result["priority"] in ("P4",)
    assert "DHCP fonctionnel" in result["cause"]


def test_dhcp_missing_address():
    result = correlate_dhcp(_dhcp(addresses=""))
    assert result["priority"] == "P1"
    assert "Absence d'adresse IPv4" in result["cause"]


def test_dhcp_apipa():
    result = correlate_dhcp(_dhcp(addresses="inet 169.254.20.4/16"))
    assert result["priority"] == "P2"
    assert "APIPA" in result["cause"]


def test_dhcp_expired_lease():
    dhcp = _dhcp()
    dhcp["lease"]["expired"] = True
    result = correlate_dhcp(dhcp)
    assert result["priority"] == "P2"
    assert "expir" in result["cause"].lower()


def test_dhcp_server_inaccessible():
    dhcp = _dhcp()
    dhcp["log"] = {
        "events": {"timeout": 2},
        "relevant_lines": ["DHCP timeout"],
        "servers": [],
    }
    result = correlate_dhcp(dhcp)
    assert result["priority"] == "P2"
    assert "Serveur DHCP" in result["cause"]


def test_dhcp_renewal_failed():
    dhcp = _dhcp()
    dhcp["lease"]["renewal_failed"] = True
    result = correlate_dhcp(dhcp)
    assert result["priority"] == "P3"
    assert "Renouvellement" in result["cause"]


def test_dhcp_missing_default_route():
    result = correlate_dhcp(_dhcp(routes="192.0.2.0/24 dev eth0"))
    assert result["priority"] == "P2"
    assert "route par défaut" in result["cause"]


def test_dhcp_missing_dns():
    result = correlate_dhcp(_dhcp(dns=False))
    assert result["priority"] == "P4"
    assert "DNS" in result["cause"]


def test_dhcp_conflict():
    dhcp = _dhcp(log={
        "events": {"conflict": 1},
        "relevant_lines": ["Address 192.0.2.20 already in use"],
        "servers": ["192.0.2.1"],
    })
    result = correlate_dhcp(dhcp)
    assert result["priority"] == "P2"
    assert "Conflit" in result["cause"]


def test_dhcp_multiple_servers():
    dhcp = _dhcp(log={
        "events": {"offer": 2},
        "relevant_lines": ["DHCPOFFER server 192.0.2.1", "DHCPOFFER server 192.0.2.2"],
        "servers": ["192.0.2.1", "192.0.2.2"],
    })
    log_result = analyze_dhcp_logs(
        "\n".join(dhcp["log"]["relevant_lines"])
    )
    assert len(log_result["servers"]) >= 2


def test_dhcp_lease_expired_parser():
    lease = analyze_lease("Lease Expired\nDHCP renewal failed")
    assert lease["expired"] is True
    assert lease["renewal_failed"] is True


def test_dhcp_renewal_policy(monkeypatch):
    monkeypatch.setenv("NODEX_DHCP_RENEW_INTERFACES", "eth1")
    monkeypatch.setenv("NODEX_API_INTERFACE", "eth0")
    assert renewal_allowed("eth1") is True
    assert renewal_allowed("eth0") is False
