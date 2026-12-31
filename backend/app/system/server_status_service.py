"""Server-status collection, incident analysis and public status assembly."""

from datetime import datetime, timezone


class ServerStatusService:
    def __init__(
        self,
        *,
        app_state,
        agent_gateway_factory,
        collect_data_report,
        analyze_report,
        collect_log_alerts,
        monitored_services,
        maybe_network_monitor,
        proposal_for_nginx_state,
        attach_action_proposals,
        attach_agent_analyses,
        nginx_restart_command,
        report_history_limit,
        action_history_limit,
    ):
        self.app_state = app_state
        self.agent_gateway_factory = agent_gateway_factory
        self.collect_data_report = collect_data_report
        self.analyze_report = analyze_report
        self.collect_log_alerts = collect_log_alerts
        self.monitored_services = monitored_services
        self.maybe_network_monitor = maybe_network_monitor
        self.proposal_for_nginx_state = proposal_for_nginx_state
        self.attach_action_proposals = attach_action_proposals
        self.attach_agent_analyses = attach_agent_analyses
        self.nginx_restart_command = nginx_restart_command
        self.report_history_limit = report_history_limit
        self.action_history_limit = action_history_limit

    def build(self, include_agent_context=False):
        with self.app_state.history_lock:
            history = self.app_state.history
            try:
                gateway = self.agent_gateway_factory(
                    report_collector=self.collect_data_report,
                    incident_analyzer=self.analyze_report,
                    log_alert_collector=self.collect_log_alerts,
                    timeout_seconds=20,
                )
                agent_result = gateway.collect_status(
                    history=history,
                    monitored_services=self.monitored_services(),
                )
                report = agent_result["report"]
                analysis = agent_result["analysis"]
                log_alerts = agent_result["alerts"]
                log_alerts_error = agent_result["alerts_error"]
            except (TimeoutError, RuntimeError, ValueError, OSError):
                previous_report = (
                    history["reports"][-1]
                    if history.get("reports")
                    else None
                )
                if previous_report is not None:
                    report = previous_report
                else:
                    timestamp = datetime.now(timezone.utc).isoformat()
                    report = {
                        "timestamp": timestamp,
                        "system": {},
                        "metrics": {},
                        "software_inventory": None,
                        "events": [],
                        "changes": [],
                        "errors": [
                            {
                                "section": "agent",
                                "message": "Communication avec l’agent indisponible.",
                            }
                        ],
                        "sources": {
                            "system_collector": {"status": "unavailable"},
                            "software_inventory": {"status": "unavailable"},
                        },
                        "summary": {
                            "total_events": 0,
                            "total_software": None,
                            "total_changes": 0,
                            "collection_complete": False,
                            "processing_complete": False,
                        },
                    }
                analysis = {
                    "timestamp": report["timestamp"],
                    "incidents": [],
                    "missing_monitored_services": [],
                    "summary": {
                        "total_incidents": 0,
                        "active_incidents": 0,
                        "resolved_incidents": 0,
                        "missing_monitored_services": 0,
                        "duplicate_report": False,
                    },
                }
                log_alerts = []
                log_alerts_error = "Communication avec l'agent indisponible."
            self.app_state.history = {
                "reports": (history["reports"] + [report])[
                    -self.report_history_limit:
                ],
                "incidents": analysis["incidents"],
            }

        proposal = self.proposal_for_nginx_state(
            self._nginx_service_state(report)
        )
        if proposal:
            log_alerts.append(
                {
                    "id": "nginx-action-" + proposal["proposal_id"],
                    "title": "Service nginx indisponible",
                    "severity": "high",
                    "priority": "P2",
                    "date": proposal["date"],
                    "count": 1,
                    "evidence": (
                        "nginx.service est en état "
                        f"{proposal['service_state']}."
                    ),
                    "recommendation": (
                        "Redémarrer nginx uniquement après validation explicite."
                    ),
                    "action": {
                        "proposal_id": proposal["proposal_id"],
                        "command": self.nginx_restart_command,
                    },
                }
            )

        network_monitor = self.maybe_network_monitor(report)
        log_alerts.extend(network_monitor["alerts"])
        self.attach_action_proposals(log_alerts)
        self.attach_agent_analyses(log_alerts)

        with self.app_state.action_lock:
            action_history = list(self.app_state.action_history)

        public_alerts = log_alerts
        if not include_agent_context:
            public_alerts = [
                {
                    key: value
                    for key, value in alert.items()
                    if key != "agent_context"
                }
                for alert in log_alerts
            ]

        return {
            "timestamp": report["timestamp"],
            "simulation": False,
            "report": report,
            "analysis": analysis,
            "alerts": public_alerts,
            "alerts_error": log_alerts_error,
            "action_history": action_history,
            "network_diagnostics": self.app_state.network_last_diagnostics,
            "network_history": (
                self.app_state.network_incident_manager.history[
                    -self.action_history_limit:
                ]
            ),
            "dns_history": (
                self.app_state.dns_monitor.history[-self.action_history_limit:]
            ),
            "performance_diagnostics": (
                self.app_state.performance_last_measurement
            ),
            "performance_history": (
                self.app_state.performance_monitor.history[
                    -self.action_history_limit:
                ]
            ),
        }

    @staticmethod
    def _nginx_service_state(report):
        metrics = report.get("metrics")
        services = metrics.get("services") if isinstance(metrics, dict) else None
        if not isinstance(services, dict) or services.get("available") is not True:
            return None
        items = services.get("items")
        if not isinstance(items, list):
            return None
        for service in items:
            if (
                isinstance(service, dict)
                and service.get("name") == "nginx.service"
            ):
                state = service.get("active_state")
                return state if state in ("active", "inactive", "failed") else None
        return None
