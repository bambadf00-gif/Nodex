"""Backend action-history and proposal helpers."""

from datetime import datetime, timezone
import secrets


class ActionService:
    def __init__(self, app_state, history_limit=100):
        self.app_state = app_state
        self.history_limit = history_limit

    def add_action_history(self, date, decision, result, status):
        with self.app_state.action_lock:
            self.app_state.action_history.append(
                {
                    "date": date,
                    "decision": decision,
                    "result": result,
                    "status": status,
                }
            )
            del self.app_state.action_history[: -self.history_limit]
            return list(self.app_state.action_history)

    def create_proposal(self, action_type, parameters=None, alert_id=None):
        if not isinstance(action_type, str) or not action_type:
            raise ValueError("Type d'action invalide.")
        if parameters is not None and not isinstance(parameters, dict):
            raise ValueError("Paramètres d'action invalides.")
        proposal = {
            "proposal_id": secrets.token_urlsafe(24),
            "action_type": action_type,
            "parameters": dict(parameters or {}),
            "date": datetime.now(timezone.utc).isoformat(),
        }
        if alert_id:
            proposal["alert_id"] = alert_id
        return proposal
