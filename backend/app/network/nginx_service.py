"""Nginx state detection, proposal lifecycle and fixed restart."""

from datetime import datetime, timezone
import secrets
import subprocess


class NginxService:
    def __init__(
        self,
        *,
        app_state,
        restart_argv,
        status_argv,
        restart_command,
    ):
        self.app_state = app_state
        self.restart_argv = restart_argv
        self.status_argv = status_argv
        self.restart_command = restart_command

    @staticmethod
    def service_state(report):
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

    def proposal_for_state(self, service_state):
        with self.app_state.action_lock:
            if service_state == "active":
                self.app_state.pending_action = None
                self.app_state.suppressed_nginx_state = None
                return None
            if service_state not in ("inactive", "failed"):
                self.app_state.pending_action = None
                return None
            if self.app_state.action_in_progress:
                return None
            if self.app_state.suppressed_nginx_state == service_state:
                return None
            pending = self.app_state.pending_action
            if pending and pending["service_state"] == service_state:
                return dict(pending)
            pending = {
                "proposal_id": secrets.token_urlsafe(24),
                "service_state": service_state,
                "date": datetime.now(timezone.utc).isoformat(),
                "reason": (
                    f"Service nginx {service_state}; redémarrage approuvé."
                ),
            }
            self.app_state.pending_action = pending
            return dict(pending)

    def execute_restart(self):
        restart_returncode = None
        try:
            restart = subprocess.run(
                self.restart_argv,
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=30,
            )
            restart_returncode = restart.returncode
        except (OSError, subprocess.SubprocessError):
            pass
        nginx_active = False
        try:
            status = subprocess.run(
                self.status_argv,
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=10,
            )
            nginx_active = (
                status.returncode == 0 and status.stdout.strip() == "active"
            )
        except (OSError, subprocess.SubprocessError):
            pass
        if restart_returncode == 0 and nginx_active:
            return "success", "nginx est actif après le redémarrage."
        if nginx_active:
            return "failed", "nginx est actif, mais le redémarrage n'a pas abouti."
        return "failed", "nginx n'est pas actif après la tentative de redémarrage."
