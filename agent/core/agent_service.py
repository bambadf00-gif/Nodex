"""Independent service boundary for NODEX monitoring and diagnosis."""

from agent.actions.action_proposals import ActionProposal


class AgentService:
    def __init__(
        self,
        report_collector,
        incident_analyzer,
        log_alert_collector,
        log_unavailable_exception=RuntimeError,
    ):
        self.report_collector = report_collector
        self.incident_analyzer = incident_analyzer
        self.log_alert_collector = log_alert_collector
        self.log_unavailable_exception = log_unavailable_exception

    def collect_status(self, history, monitored_services):
        report = self.report_collector()
        analysis = self.incident_analyzer(
            report,
            history=history,
            monitored_services=monitored_services,
        )
        try:
            alerts = self.log_alert_collector()
            alerts_error = None
        except self.log_unavailable_exception:
            alerts = []
            alerts_error = (
                "Lecture de journalctl indisponible (outil absent, "
                "délai dépassé ou accès refusé)."
            )
        return {
            "report": report,
            "analysis": analysis,
            "alerts": alerts,
            "alerts_error": alerts_error,
        }

    def diagnose_status(self, history=None, monitored_services=()):
        status = self.collect_status(
            history=history or {"reports": [], "incidents": []},
            monitored_services=monitored_services,
        )
        return {
            "timestamp": status["report"].get("timestamp"),
            "incidents": status["analysis"].get("incidents", []),
            "alerts": status["alerts"],
            "alerts_error": status["alerts_error"],
            "facts": {
                "report_available": isinstance(status["report"], dict),
                "active_incidents": status["analysis"].get("summary", {}).get(
                    "active_incidents",
                    0,
                ),
            },
        }

    def investigate_alert(self, alert):
        if not isinstance(alert, dict):
            raise ValueError("Alerte invalide.")
        required = ("id", "title", "evidence", "recommendation")
        if any(not isinstance(alert.get(key), str) for key in required):
            raise ValueError("Alerte incomplète.")
        return {
            "alert_id": alert["id"],
            "report": (
                f"Constat: {alert['evidence']}\n"
                f"Cause probable: à confirmer avec les outils disponibles\n"
                f"Solution: {alert['recommendation']}"
            ),
            "tools_used": [],
            "status": "completed",
        }

    def analyze_incident(self, incident):
        if not isinstance(incident, dict):
            raise ValueError("Incident invalide.")
        return {
            "incident_id": incident.get("id"),
            "facts": list(incident.get("evidence", [])),
            "probable_cause": incident.get("title"),
            "confidence": "low",
            "solution": incident.get("recommendation", ""),
        }

    def propose_action(self, alert, action_type, parameters=None):
        if not isinstance(alert, dict) or not isinstance(alert.get("id"), str):
            raise ValueError("Alerte invalide.")
        return ActionProposal(
            alert_id=alert["id"],
            action_type=action_type,
            parameters=parameters or {},
        ).to_dict()

    def verify_intervention(self, action_type, before, after):
        if not isinstance(action_type, str):
            raise ValueError("Type d'action invalide.")
        before_status = before if isinstance(before, dict) else {}
        after_status = after if isinstance(after, dict) else {}
        return {
            "action_type": action_type,
            "resolved": before_status != after_status and bool(after_status),
            "before": before_status,
            "after": after_status,
        }
