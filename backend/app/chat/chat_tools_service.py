"""Chat tool execution and explicit-tool orchestration."""

import ipaddress
import re


class ChatToolsService:
    def __init__(
        self,
        *,
        get_service_status,
        get_service_logs,
        is_monitored_service,
        get_listening_ports,
        get_recent_connections,
        get_top_processes,
        safe_tool_alert,
        run_linux_helper,
        collect_data_report,
        run_network_diagnostics,
        dns_monitor,
        performance_monitor,
        api_network_interface,
    ):
        self.get_service_status = get_service_status
        self.get_service_logs = get_service_logs
        self.is_monitored_service = is_monitored_service
        self.get_listening_ports = get_listening_ports
        self.get_recent_connections = get_recent_connections
        self.get_top_processes = get_top_processes
        self.safe_tool_alert = safe_tool_alert
        self.run_linux_helper = run_linux_helper
        self.collect_data_report = collect_data_report
        self.run_network_diagnostics = run_network_diagnostics
        self.dns_monitor = dns_monitor
        self.performance_monitor = performance_monitor
        self.api_network_interface = api_network_interface

    def execute(self, name, arguments, context):
        if not isinstance(arguments, dict):
            return {"error": "Paramètres d'outil invalides."}
        if name in ("get_service_status", "get_service_logs"):
            if set(arguments) != {"service"}:
                return {"error": "Paramètres de service invalides."}
            service = arguments["service"]
            if not self.is_monitored_service(service):
                return {"error": "Service non autorisé."}
            if name == "get_service_status":
                return self.get_service_status(service)
            return self.get_service_logs(service)
        if name == "check_ip_blocked":
            return self._check_ip_blocked(arguments)
        if arguments != {}:
            return {"error": "Cet outil n'accepte aucun paramètre."}
        if name == "get_status":
            return self._get_status(context)
        if name == "get_network_diagnostics":
            return self._get_network_diagnostics(context)
        if name == "get_dhcp_diagnostics":
            return self._get_dhcp_diagnostics(context)
        if name == "get_dns_diagnostics":
            return self._get_dns_diagnostics(context)
        if name == "get_network_performance":
            return self._get_network_performance(context)
        if name == "get_alerts":
            alerts = context.get("alerts", [])
            return {
                "alerts": [
                    self.safe_tool_alert(alert)
                    for alert in alerts[:10]
                    if isinstance(alert, dict)
                ]
            }
        if name == "get_recent_errors":
            alerts = context.get("alerts", [])
            return {
                "errors": [
                    self.safe_tool_alert(alert)
                    for alert in alerts
                    if isinstance(alert, dict) and alert.get("priority") == "P4"
                ][:10]
            }
        if name == "get_listening_ports":
            return self.get_listening_ports()
        if name == "get_recent_connections":
            return self.get_recent_connections()
        if name == "get_top_processes":
            return self.get_top_processes()
        return {"error": "Outil non autorisé."}

    def _check_ip_blocked(self, arguments):
        if set(arguments) != {"source_ip"}:
            return {"error": "Adresse IP invalide."}
        source_ip = arguments["source_ip"]
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            return {"error": "Adresse IP invalide."}
        status, result = self.run_linux_helper(
            ["check-ssh-ip", "--source-ip", source_ip],
            timeout=15,
        )
        if status != "success":
            return {"error": result}
        state, separator, firewall = result.partition(":")
        if separator != ":" or state not in ("blocked", "not_blocked"):
            return {"error": "Résultat du pare-feu non confirmé."}
        return {
            "source_ip": source_ip,
            "status": state,
            "firewall": firewall,
            "scope": "SSH port 22",
        }

    def _get_status(self, context):
        metrics = context.get("metrics", {})
        if not isinstance(metrics, dict):
            metrics = {}
        safe_metrics = {
            key: value
            for key, value in metrics.items()
            if key in ("cpu_usage_percent", "ram_usage_percent", "disk_usage_percent")
            and (value is None or isinstance(value, (int, float)))
        }
        incidents = context.get("incidents", [])
        return {
            "timestamp": context.get("timestamp"),
            "simulation": context.get("simulation"),
            "metrics": safe_metrics,
            "incidents": [
                {
                    key: incident[key]
                    for key in ("id", "type", "severity", "status", "title")
                    if key in incident
                }
                for incident in incidents
                if isinstance(incident, dict)
            ][:10],
        }

    def _get_network_diagnostics(self, context):
        diagnostics = context.get("network_diagnostics")
        if not isinstance(diagnostics, dict):
            return {"status": "no_recent_diagnostic", "diagnostics": None}
        safe_diagnoses = []
        for diagnosis in diagnostics.get("diagnoses", [])[:10]:
            if not isinstance(diagnosis, dict):
                continue
            interface = diagnosis.get("interface")
            gateway = diagnosis.get("gateway")
            safe_diagnoses.append(
                {
                    "interface": (
                        {
                            "name": interface.get("name"),
                            "is_up": interface.get("is_up"),
                            "ipv4": interface.get("ipv4"),
                            "mac_address": interface.get("mac_address"),
                            "gateway": interface.get("gateway"),
                        }
                        if isinstance(interface, dict)
                        else None
                    ),
                    "gateway_test": (
                        {
                            "reachable": gateway.get("reachable"),
                            "packet_loss_percent": gateway.get("packet_loss_percent"),
                            "latency_avg_ms": gateway.get("latency_avg_ms"),
                        }
                        if isinstance(gateway, dict)
                        else None
                    ),
                    "internet": [
                        {
                            "destination": result.get("destination"),
                            "reachable": result.get("reachable"),
                            "packet_loss_percent": result.get("packet_loss_percent"),
                            "latency_avg_ms": result.get("latency_avg_ms"),
                        }
                        for result in diagnosis.get("internet", [])[:4]
                        if isinstance(result, dict)
                    ],
                    "dns": diagnosis.get("dns"),
                    "priority": diagnosis.get("priority"),
                    "cause": diagnosis.get("cause"),
                    "confidence": diagnosis.get("confidence"),
                    "solution": diagnosis.get("solution"),
                }
            )
        return {
            "status": "available",
            "timestamp": diagnostics.get("timestamp"),
            "diagnoses": safe_diagnoses,
        }

    def _get_dhcp_diagnostics(self, context):
        diagnostics = context.get("network_diagnostics")
        if not isinstance(diagnostics, dict):
            return {"status": "no_recent_diagnostic", "dhcp": None}
        dhcp_diagnoses = []
        for diagnosis in diagnostics.get("diagnoses", [])[:10]:
            if not isinstance(diagnosis, dict) or diagnosis.get("kind") != "dhcp":
                continue
            dhcp = diagnosis.get("dhcp")
            dhcp_diagnoses.append(
                {
                    "interface": diagnosis.get("interface", {}).get("name"),
                    "manager": dhcp.get("manager") if isinstance(dhcp, dict) else None,
                    "addresses": dhcp.get("addresses") if isinstance(dhcp, dict) else [],
                    "gateway": dhcp.get("gateway") if isinstance(dhcp, dict) else None,
                    "dns_configured": dhcp.get("dns_configured") if isinstance(dhcp, dict) else None,
                    "lease": dhcp.get("lease") if isinstance(dhcp, dict) else {},
                    "servers": (
                        dhcp.get("dhcp_log", {}).get("servers", [])
                        if isinstance(dhcp, dict)
                        else []
                    ),
                    "priority": diagnosis.get("priority"),
                    "cause": diagnosis.get("cause"),
                    "confidence": diagnosis.get("confidence"),
                    "solution": diagnosis.get("solution"),
                }
            )
        return {
            "status": "no_anomaly" if not dhcp_diagnoses else "available",
            "timestamp": diagnostics.get("timestamp"),
            "dhcp": dhcp_diagnoses,
        }

    def _get_dns_diagnostics(self, context):
        measurement = context.get("dns_history")
        if not isinstance(measurement, list) or not measurement:
            measurement = []
        latest = measurement[-1] if measurement else None
        if not isinstance(latest, dict):
            return {"dns": None}
        diagnosis = latest.get("diagnosis", {})
        return {
            "timestamp": latest.get("timestamp"),
            "configuration": latest.get("configuration"),
            "domain_results": latest.get("domain_results", [])[:10],
            "server_results": latest.get("server_results", [])[:12],
            "performance": latest.get("performance", {}),
            "logs": latest.get("logs", {}),
            "priority": diagnosis.get("priority"),
            "cause": diagnosis.get("cause"),
            "confidence": diagnosis.get("confidence"),
            "solution": diagnosis.get("solution"),
        }

    def _get_network_performance(self, context):
        latest = context.get("performance_diagnostics")
        if not isinstance(latest, dict):
            return {"status": "no_recent_diagnostic", "performance": None}
        measurements = [
            item
            for item in (
                latest.get("interfaces")
                if isinstance(latest.get("interfaces"), list)
                else latest.get("measurements", [])
            )
            if isinstance(item, dict)
        ]
        return {
            "status": "available" if measurements else "no_interface_measurement",
            "timestamp": latest.get("timestamp"),
            "interfaces": [
                {
                    "interface": item.get("interface"),
                    "is_up": item.get("is_up"),
                    "speed_mbps": item.get("speed_mbps"),
                    "bandwidth": item.get("bandwidth"),
                    "latency": item.get("latency"),
                    "packet_counters": item.get("packet_counters"),
                    "connections": item.get("connections"),
                    "processes": item.get("processes"),
                    "findings": item.get("findings"),
                }
                for item in measurements[:10]
            ],
        }

    def explicit_tools(self, message):
        if not isinstance(message, str):
            return []
        names = (
            "get_status",
            "get_network_diagnostics",
            "get_dhcp_diagnostics",
            "get_dns_diagnostics",
            "get_network_performance",
            "get_alerts",
            "get_recent_errors",
            "get_listening_ports",
            "get_recent_connections",
            "get_top_processes",
        )
        return [
            name
            for name in names
            if re.search(
                r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])",
                message,
            )
        ]

    def fresh_context(self, context, requested_tools):
        fresh_context = dict(context)
        requested = set(requested_tools)
        network_tools = {"get_network_diagnostics", "get_dhcp_diagnostics"}
        report = None
        if requested & network_tools:
            report = self.collect_data_report()
            metrics = report.get("metrics")
            network = metrics.get("network") if isinstance(metrics, dict) else None
            if network is None:
                network = report.get("network")
            if not isinstance(network, dict):
                network = {}
            fresh_context["network_diagnostics"] = self.run_network_diagnostics(network)
        if "get_dns_diagnostics" in requested:
            measurement = self.dns_monitor.run(
                interface=self.api_network_interface() or None
            )
            fresh_context["dns_history"] = [measurement]
        if "get_network_performance" in requested:
            if report is None:
                report = self.collect_data_report()
            fresh_context["performance_diagnostics"] = (
                self.performance_monitor.run(report)
            )
        return fresh_context

    def call_with_explicit_tools(
        self,
        message,
        context,
        history,
        model_callback,
    ):
        requested_tools = self.explicit_tools(message)
        if not requested_tools:
            return model_callback(message, context, history=history)
        context = self.fresh_context(context, requested_tools)
        forced_results = {
            name: self.execute(name, {}, context)
            for name in requested_tools
        }
        forced_context = dict(context)
        forced_context["forced_tool_results"] = forced_results
        result = model_callback(message, forced_context, history=history)
        if result is None:
            return None
        result["tools_used"] = list(
            dict.fromkeys(requested_tools + result.get("tools_used", []))
        )
        return result
