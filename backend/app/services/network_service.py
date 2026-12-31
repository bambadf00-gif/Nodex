"""Network address alerts and bounded network monitoring."""

from datetime import datetime, timezone
import os
import time


class NetworkService:
    def __init__(
        self,
        *,
        app_state,
        repairable_network_interfaces,
        api_network_interface,
        run_network_diagnostics,
        dns_monitor,
        performance_monitor,
        network_check_interval,
        monotonic=time.monotonic,
    ):
        self.app_state = app_state
        self.repairable_network_interfaces = repairable_network_interfaces
        self.api_network_interface = api_network_interface
        self.run_network_diagnostics = run_network_diagnostics
        self.dns_monitor = dns_monitor
        self.performance_monitor = performance_monitor
        self.network_check_interval = network_check_interval
        self.monotonic = monotonic

    def address_alerts(self, report):
        metrics = report.get("metrics")
        network = metrics.get("network") if isinstance(metrics, dict) else None
        if network is None:
            network = report.get("network")
        interfaces = network.get("interfaces") if isinstance(network, dict) else None
        if not isinstance(interfaces, list):
            return []
        repairable = set(self.repairable_network_interfaces())
        api_interface = self.api_network_interface()
        alerts = []
        for interface in interfaces:
            if not isinstance(interface, dict):
                continue
            name = interface.get("name")
            if name == "lo":
                continue
            if (
                not isinstance(name, str)
                or name not in repairable
                or name == api_interface
            ):
                continue
            problems = []
            if interface.get("is_up") is False:
                problems.append("interface désactivée")
            ipv4 = interface.get("ipv4_addresses")
            if not isinstance(ipv4, list) or not any(
                isinstance(address, str) and address for address in ipv4
            ):
                problems.append("aucune adresse IPv4")
            if not interface.get("gateway"):
                problems.append("passerelle absente")
            if not problems:
                continue
            alerts.append(
                {
                    "id": f"network-address-{name}",
                    "title": f"Adressage IP défectueux sur {name}",
                    "severity": "high",
                    "priority": "P2",
                    "date": datetime.now(timezone.utc).isoformat(),
                    "count": 1,
                    "evidence": (
                        f"Interface {name} : " + ", ".join(problems) + "."
                    ),
                    "recommendation": (
                        "Vérifier puis reconfigurer uniquement cette interface "
                        "après validation de l’administrateur."
                    ),
                    "kind": "network_address",
                    "action_type": "network_reconfigure",
                    "agent_context": {
                        "interface": name,
                        "problems": problems,
                    },
                }
            )
        return alerts

    def monitor(self, report):
        now = self.monotonic()
        try:
            check_interval = float(
                os.environ.get(
                    "NODEX_NETWORK_MONITOR_INTERVAL",
                    str(self.network_check_interval),
                )
            )
            if not 5 <= check_interval <= 3600:
                check_interval = float(self.network_check_interval)
        except ValueError:
            check_interval = float(self.network_check_interval)
        if now - self.app_state.network_last_check < check_interval:
            return {
                "diagnostics": self.app_state.network_last_diagnostics,
                "performance": self.app_state.performance_last_measurement,
                "alerts": [
                    state["incident"]
                    for state in (
                        self.app_state.network_incident_manager.active.values()
                    )
                ],
                "history": self.app_state.network_incident_manager.history,
            }
        self.app_state.network_last_check = now
        metrics = report.get("metrics")
        network = metrics.get("network") if isinstance(metrics, dict) else None
        if network is None:
            network = report.get("network")
        if not isinstance(network, dict):
            network = {}
        diagnostics = self.run_network_diagnostics(network)
        self.app_state.network_last_diagnostics = diagnostics
        dns_interface = self.api_network_interface() or None
        dns_measurement = self.dns_monitor.run(interface=dns_interface)
        self.app_state.dns_last_measurement = dns_measurement
        dns_diagnosis = dns_measurement["diagnosis"]
        if dns_diagnosis["priority"] != "P4" or (
            "panne" in dns_diagnosis["cause"].casefold()
            or "serveur" in dns_diagnosis["cause"].casefold()
            or "dns" in dns_diagnosis["cause"].casefold()
            and "fonctionnel" not in dns_diagnosis["cause"].casefold()
        ):
            diagnostics["diagnoses"].append(
                {
                    "incident_id": "dns-connectivity",
                    "interface": {
                        "name": dns_interface or "dns",
                        "ipv4": [],
                        "mac_address": None,
                        "gateway": None,
                    },
                    "gateway": {},
                    "internet": [],
                    "dns": dns_diagnosis,
                    "priority": dns_diagnosis["priority"],
                    "cause": dns_diagnosis["cause"],
                    "confidence": dns_diagnosis["confidence"],
                    "solution": dns_diagnosis["solution"],
                    "timestamp": dns_measurement["timestamp"],
                    "kind": "dns",
                    "dns": dns_measurement,
                }
            )
        performance = self.performance_monitor.run(report)
        self.app_state.performance_last_measurement = performance
        diagnostics["diagnoses"].extend(performance["diagnoses"])
        update = self.app_state.network_incident_manager.update(diagnostics)
        return {
            "diagnostics": diagnostics,
            "alerts": update["alerts"],
            "resolved": update["resolved"],
            "history": update["history"],
        }
