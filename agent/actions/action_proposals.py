"""Validated action proposals without execution capability."""


ACTION_TYPES = frozenset(
    {
        "nginx_restart",
        "ssh_terminate_session",
        "ssh_block_ip",
        "ssh_lock_password",
        "network_reconfigure",
        "dhcp_renew",
        "dns_flush_cache",
    }
)


class ActionProposal:
    def __init__(self, alert_id, action_type, parameters=None):
        if not isinstance(alert_id, str) or not alert_id:
            raise ValueError("Identifiant d'alerte invalide.")
        if action_type not in ACTION_TYPES:
            raise ValueError("Type d'action non autorisé.")
        if not isinstance(parameters, dict):
            raise ValueError("Paramètres d'action invalides.")
        self.alert_id = alert_id
        self.action_type = action_type
        self.parameters = dict(parameters)

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "action_type": self.action_type,
            "parameters": dict(self.parameters),
            "requires_human_approval": True,
        }
