"""Backend adapter for the independent NODEX agent service."""

from agent.core.agent_service import AgentService
from backend.app.alerts.log_alerts import JournalUnavailable
from concurrent.futures import ThreadPoolExecutor, TimeoutError


class AgentGateway:
    def __init__(
        self,
        report_collector,
        incident_analyzer,
        log_alert_collector,
        timeout_seconds=30,
    ):
        self.service = AgentService(
            report_collector=report_collector,
            incident_analyzer=incident_analyzer,
            log_alert_collector=log_alert_collector,
            log_unavailable_exception=JournalUnavailable,
        )
        self.timeout_seconds = timeout_seconds

    def collect_status(self, history, monitored_services):
        if not isinstance(history, dict):
            raise ValueError("Historique agent invalide.")
        if not isinstance(monitored_services, (list, tuple)):
            raise ValueError("Services surveillés invalides.")
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(
            self.service.collect_status,
            history,
            monitored_services,
        )
        try:
            result = future.result(timeout=self.timeout_seconds)
        except TimeoutError as error:
            future.cancel()
            raise TimeoutError(
                "Communication avec l'agent dépassée."
            ) from error
        except Exception as error:
            raise RuntimeError(
                "Agent indisponible ou diagnostic invalide."
            ) from error
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        if not isinstance(result, dict):
            raise ValueError("Réponse agent invalide.")
        if not all(
            key in result
            for key in ("report", "analysis", "alerts", "alerts_error")
        ):
            raise ValueError("Structure agent incomplète.")
        return result

    def diagnose_status(self, history=None, monitored_services=()):
        return self.service.diagnose_status(
            history=history,
            monitored_services=monitored_services,
        )

    def investigate_alert(self, alert):
        return self.service.investigate_alert(alert)

    def analyze_incident(self, incident):
        return self.service.analyze_incident(incident)

    def propose_action(self, alert, action_type, parameters=None):
        return self.service.propose_action(
            alert,
            action_type,
            parameters,
        )

    def verify_intervention(self, action_type, before, after):
        return self.service.verify_intervention(
            action_type,
            before,
            after,
        )
