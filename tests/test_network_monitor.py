"""Tests mocked of the read-only network connectivity monitor."""

from nodex_engine.network.interface_detector import detect_interfaces
from nodex_engine.network.network_diagnostics import correlate
from nodex_engine.network.network_incident_manager import NetworkIncidentManager
from nodex_engine.network.packet_loss_analyzer import analyze_ping_output
from nodex_engine.network.dhcp_diagnostics import correlate_dhcp
from nodex_engine.network.dhcp_log_analyzer import analyze_dhcp_logs
from nodex_engine.network.dhcp_lease_analyzer import analyze_lease
from nodex_engine.network.dhcp_remediation import interface_allowlist, renewal_allowed
from nodex_engine.network.dns_diagnostics import correlate_dns
from nodex_engine.network.dns_performance_analyzer import analyze_dns_results
from nodex_engine.network.dns_log_analyzer import analyze_dns_logs
from nodex_engine.network.dns_resolver_checker import _dns_query
from nodex_engine.network.bandwidth_analyzer import calculate_bandwidth
from nodex_engine.network.traffic_analyzer import classify_traffic
from nodex_engine.network.process_network_analyzer import identify_processes
from nodex_engine.network.performance_diagnostics import diagnose_performance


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


def test_loopback_does_not_require_gateway():
    result = correlate(
        interface(name="lo", ipv4=["127.0.0.1"], is_up=True),
        gateway(reachable=False),
        internet(False),
    )
    assert result["priority"] == "P4"
    assert "Loopback" in result["cause"]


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


def test_loopback_dhcp_correlation_is_not_a_dhcp_issue():
    from nodex_engine.network.dhcp_diagnostics import correlate_dhcp

    result = correlate_dhcp(
        {
            "interface": "lo",
            "addresses": "127.0.0.1/8",
            "routes": "",
            "link": "state UNKNOWN",
        }
    )
    assert result["priority"] == "P4"
    assert "DHCP requis" in result["cause"]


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


def dns_config(nameservers=None):
    return {
        "nameservers": nameservers if nameservers is not None else ["192.0.2.53"],
        "search_domains": ["example.local"],
        "manager": "NetworkManager",
        "resolved_active": True,
    }


def dns_result(resolved=True, code="NOERROR", latency=20.0, server=None):
    return {
        "server": server,
        "domain": "example.com",
        "resolved": resolved,
        "response_code": code,
        "latency_ms": latency,
        "addresses": ["203.0.113.10"] if resolved else [],
        "error": None if resolved else f"Erreur {code}.",
    }


def test_dns_functional():
    domain = [dns_result()]
    server = [dns_result(server="192.0.2.53")]
    performance = analyze_dns_results(domain + server)
    result = correlate_dns(dns_config(), domain, server, performance)
    assert result["priority"] == "P4"
    assert "DNS fonctionnel" in result["cause"]


def test_dns_not_configured():
    result = correlate_dns(
        dns_config(nameservers=[]),
        [],
        [],
        analyze_dns_results([]),
    )
    assert result["priority"] == "P2"
    assert "non configurés" in result["cause"]


def test_dns_nxdomain():
    result = correlate_dns(
        dns_config(),
        [dns_result(False, "NXDOMAIN")],
        [dns_result(False, "NXDOMAIN", server="192.0.2.53")],
        analyze_dns_results([dns_result(False, "NXDOMAIN")]),
    )
    assert result["priority"] == "P4"
    assert "NXDOMAIN" in result["cause"]


def test_dns_servfail():
    result = correlate_dns(
        dns_config(),
        [dns_result(False, "SERVFAIL")],
        [dns_result(False, "SERVFAIL", server="192.0.2.53")],
        analyze_dns_results([dns_result(False, "SERVFAIL")]),
    )
    assert result["priority"] == "P2"
    assert "SERVFAIL" in result["cause"]


def test_dns_refused():
    result = correlate_dns(
        dns_config(),
        [dns_result(False, "REFUSED")],
        [dns_result(False, "REFUSED", server="192.0.2.53")],
        analyze_dns_results([dns_result(False, "REFUSED")]),
    )
    assert result["priority"] == "P2"
    assert "REFUSED" in result["cause"]


def test_dns_timeout():
    result = correlate_dns(
        dns_config(),
        [dns_result(False, "TIMEOUT")],
        [dns_result(False, "TIMEOUT", server="192.0.2.53")],
        analyze_dns_results([dns_result(False, "TIMEOUT")]),
    )
    assert result["priority"] == "P2"
    assert "injoignables" in result["cause"]


def test_dns_slow():
    result = correlate_dns(
        dns_config(),
        [dns_result(True, "NOERROR", 300.0)],
        [dns_result(True, "NOERROR", 300.0, "192.0.2.53")],
        analyze_dns_results(
            [dns_result(True, "NOERROR", 300.0)],
            latency_threshold_ms=150,
        ),
    )
    assert result["priority"] == "P3"
    assert "Latence" in result["cause"]


def test_dns_intermittent():
    performance = analyze_dns_results([
        dns_result(True),
        dns_result(False, "TIMEOUT"),
    ])
    result = correlate_dns(
        dns_config(),
        [
            dns_result(True),
            dns_result(False, "TIMEOUT"),
        ],
        [],
        performance,
    )
    assert result["priority"] == "P3"
    assert "intermittente" in result["cause"]


def test_dns_secondary_server_available():
    result = correlate_dns(
        dns_config(["192.0.2.53", "192.0.2.54"]),
        [dns_result(True), dns_result(False, "TIMEOUT")],
        [
            dns_result(True, "NOERROR", 20.0, "192.0.2.54"),
            dns_result(False, "TIMEOUT", None, "192.0.2.53"),
        ],
        analyze_dns_results([]),
    )
    assert result["priority"] == "P2"
    assert "secondaire" in result["cause"]


def test_dns_log_analyzer():
    logs = analyze_dns_logs(
        "systemd-resolved: Timeout DNS\n"
        "NetworkManager: DNS SERVFAIL\n"
        "systemd-resolved started",
    )
    assert "timeout" in logs["events"]
    assert "servfail" in logs["events"]


def test_dns_udp_timeout(monkeypatch):
    import socket

    class FakeSocket:
        def settimeout(self, _timeout):
            pass
        def sendto(self, *_args):
            pass
        def recvfrom(self, _size):
            raise socket.timeout()
        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", lambda *_args: FakeSocket())
    result = _dns_query("192.0.2.53", "example.com", 1)
    assert result["response_code"] == "TIMEOUT"


def test_performance_normal_traffic():
    previous = {"bytes_received": 1000, "bytes_sent": 500}
    current = {"bytes_received": 10100, "bytes_sent": 5500, "speed_mbps": 1000}
    bandwidth = calculate_bandwidth(previous, current, 1)
    assert bandwidth["rx_bps"] == 72800
    assert bandwidth["tx_bps"] == 40000


def test_ingress_traffic_spike():
    bandwidth = {"rx_bps": 900_000_000, "tx_bps": 1000, "rx_percent": 90, "tx_percent": 0}
    findings = classify_traffic(
        bandwidth,
        {"drops_in": 0, "drops_out": 0, "errors_in": 0, "errors_out": 0},
        {"drops_in": 0, "drops_out": 0, "errors_in": 0, "errors_out": 0},
        previous_bandwidth={"rx_bps": 100_000, "tx_bps": 1000},
    )
    assert "rx_saturation" in findings


def test_egress_traffic_spike():
    bandwidth = {"rx_bps": 1000, "tx_bps": 900_000_000, "rx_percent": 0, "tx_percent": 90}
    findings = classify_traffic(
        bandwidth,
        {"drops_in": 0, "drops_out": 0, "errors_in": 0, "errors_out": 0},
        {"drops_in": 0, "drops_out": 0, "errors_in": 0, "errors_out": 0},
        previous_bandwidth={"rx_bps": 1000, "tx_bps": 100_000},
    )
    assert "tx_saturation" in findings


def test_sustained_saturation():
    diagnosis = diagnose_performance(
        "eth0",
        {"rx_bps": 900_000_000, "tx_bps": 1000, "rx_percent": 90, "tx_percent": 0},
        ["rx_saturation"],
        [],
        {},
        {"active_connections": 10, "waiting_connections": 2, "total_connections": 12},
        3,
        {
            "rx_threshold_percent": 80,
            "tx_threshold_percent": 80,
            "latency_threshold_ms": 150,
            "loss_threshold_percent": 10,
            "connection_threshold": 500,
        },
    )
    assert diagnosis["priority"] == "P2"
    assert "Saturation prolongée" in diagnosis["cause"]


def test_performance_latency_and_loss():
    diagnosis = diagnose_performance(
        "eth0",
        {"rx_bps": 1000, "tx_bps": 1000, "rx_percent": 1, "tx_percent": 1},
        [],
        [{"destination": "1.1.1.1", "reachable": True, "latency_avg_ms": 300, "packet_loss_percent": 20}],
        {"errors_in": 0, "errors_out": 0, "drops_in": 0, "drops_out": 0},
        {"active_connections": 10, "waiting_connections": 2, "total_connections": 12},
        0,
        {
            "rx_threshold_percent": 80,
            "tx_threshold_percent": 80,
            "latency_threshold_ms": 150,
            "loss_threshold_percent": 10,
            "connection_threshold": 500,
        },
    )
    assert diagnosis["priority"] == "P3"
    assert "Latence élevée" in diagnosis["cause"]


def test_interface_errors():
    diagnosis = diagnose_performance(
        "eth0",
        {"rx_bps": 1000, "tx_bps": 1000, "rx_percent": 1, "tx_percent": 1},
        ["interface_errors"],
        [],
        {"errors_in": 5, "errors_out": 2, "drops_in": 0, "drops_out": 0},
        {"active_connections": 10, "waiting_connections": 2, "total_connections": 12},
        0,
        {
            "rx_threshold_percent": 80,
            "tx_threshold_percent": 80,
            "latency_threshold_ms": 150,
            "loss_threshold_percent": 10,
            "connection_threshold": 500,
        },
    )
    assert diagnosis["priority"] == "P3"
    assert "Erreurs" in diagnosis["cause"]


def test_many_connections():
    diagnosis = diagnose_performance(
        "eth0",
        {"rx_bps": 1000, "tx_bps": 1000, "rx_percent": 1, "tx_percent": 1},
        [],
        [],
        {},
        {"active_connections": 600, "waiting_connections": 100, "total_connections": 700},
        0,
        {
            "rx_threshold_percent": 80,
            "tx_threshold_percent": 80,
            "latency_threshold_ms": 150,
            "loss_threshold_percent": 10,
            "connection_threshold": 500,
        },
    )
    assert diagnosis["priority"] == "P3"
    assert "connexions" in diagnosis["cause"]


def test_process_identification():
    processes = identify_processes({
        "connections": [
            {"pid": 42, "process": "nginx", "status": "ESTABLISHED"},
            {"pid": 42, "process": "nginx", "status": "ESTABLISHED"},
            {"pid": 7, "process": "node", "status": "ESTABLISHED"},
        ]
    })
    assert processes[0]["process"] == "nginx"
    assert processes[0]["connection_count"] == 2


def test_unidentified_processes():
    processes = identify_processes({"connections": []})
    assert processes == []


def test_performance_recovery():
    diagnosis = diagnose_performance(
        "eth0",
        {"rx_bps": 1000, "tx_bps": 1000, "rx_percent": 1, "tx_percent": 1},
        [],
        [],
        {},
        {"active_connections": 10, "waiting_connections": 2, "total_connections": 12},
        0,
        {
            "rx_threshold_percent": 80,
            "tx_threshold_percent": 80,
            "latency_threshold_ms": 150,
            "loss_threshold_percent": 10,
            "connection_threshold": 500,
        },
    )
    assert diagnosis is None


def test_intermittent_performance_anomaly():
    findings = classify_traffic(
        {"rx_bps": 10_000_000, "tx_bps": 1000, "rx_percent": 1, "tx_percent": 0},
        {"drops_in": 0, "drops_out": 0, "errors_in": 0, "errors_out": 0},
        {"drops_in": 0, "drops_out": 0, "errors_in": 0, "errors_out": 0},
        previous_bandwidth={"rx_bps": 100_000, "tx_bps": 1000},
    )
    assert "rx_spike" in findings
