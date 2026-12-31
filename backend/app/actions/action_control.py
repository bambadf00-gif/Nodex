"""Backend-side validation for agent action proposals."""

import re


ACTION_TYPES = frozenset(
    {
        "nginx_restart",
        "ssh_diagnostics",
        "sudo_diagnostics",
        "error_diagnostics",
        "ssh_terminate_session",
        "ssh_block_ip",
        "ssh_lock_password",
        "network_reconfigure",
        "dhcp_renew",
        "dns_flush_cache",
    }
)

INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def validate_action_request(action_type, parameters=None):
    if action_type not in ACTION_TYPES:
        raise ValueError("Action non autorisée.")
    parameters = parameters if isinstance(parameters, dict) else {}

    if action_type in (
        "network_reconfigure",
        "dhcp_renew",
    ):
        interface = parameters.get("interface")
        if not isinstance(interface, str) or not INTERFACE.fullmatch(interface):
            raise ValueError("Interface invalide.")
    if action_type in (
        "ssh_block_ip",
        "ssh_terminate_session",
        "ssh_lock_password",
    ):
        if not parameters:
            raise ValueError("Paramètres SSH invalides.")
    return {
        "action_type": action_type,
        "parameters": dict(parameters),
        "requires_human_approval": True,
    }
