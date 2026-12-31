"""Masked chat context and read-only system tool helpers."""

import json
import re
import subprocess

import psutil


class SystemContextService:
    def __init__(
        self,
        *,
        app_state,
        collect_data_report,
        analyze_report,
        collect_log_alerts,
        journal_unavailable_exception,
        monitored_services,
        is_monitored_service,
        nginx_service_state,
        mask_investigation_text,
        collect_processes_info,
        run_investigation_command,
    ):
        self.app_state = app_state
        self.collect_data_report = collect_data_report
        self.analyze_report = analyze_report
        self.collect_log_alerts = collect_log_alerts
        self.journal_unavailable_exception = journal_unavailable_exception
        self.monitored_services = monitored_services
        self.is_monitored_service = is_monitored_service
        self.nginx_service_state = nginx_service_state
        self.mask_investigation_text = mask_investigation_text
        self.collect_processes_info = collect_processes_info
        self.run_investigation_command = run_investigation_command

    def chat_context(self, alert_id, status=None):
        if status is None:
            report = self.collect_data_report()
            analysis = self.analyze_report(
                report,
                history={"reports": [], "incidents": []},
                monitored_services=self.monitored_services(),
            )
            try:
                alerts = self.collect_log_alerts()
            except self.journal_unavailable_exception:
                alerts = []
        else:
            report = status["report"]
            analysis = status["analysis"]
            alerts = status["alerts"]

        safe_alerts = [
            {
                "id": alert["id"],
                "priority": alert["priority"],
                "title": alert["title"],
                "date": alert["date"],
                "count": alert["count"],
                "evidence": alert["evidence"],
                "recommendation": alert["recommendation"],
            }
            for alert in alerts
        ]
        for safe_alert, alert in zip(safe_alerts, alerts):
            investigation = alert.get("investigation")
            if isinstance(investigation, dict):
                safe_alert["investigation"] = {
                    "status": investigation.get("status"),
                    "report": investigation.get("report", "")[:2000],
                    "tools_used": investigation.get("tools_used", [])[:6],
                }
            proposals = []
            action = alert.get("action")
            if isinstance(action, dict) and isinstance(
                action.get("proposal_id"), str
            ):
                proposals.append(
                    {"label": "Redémarrage nginx (validation requise)"}
                )
            ssh_actions = alert.get("ssh_actions")
            if isinstance(ssh_actions, list):
                proposals.extend(
                    {"label": proposal["label"]}
                    for proposal in ssh_actions[:3]
                    if isinstance(proposal, dict)
                    and isinstance(proposal.get("proposal_id"), str)
                    and isinstance(proposal.get("label"), str)
                )
            if proposals:
                safe_alert["existing_action_proposals"] = proposals[:4]
            ssh_context = alert.get("agent_context")
            if (
                alert.get("kind") != "ssh_success_after_failures"
                or not isinstance(ssh_context, dict)
            ):
                continue
            details = {
                key: value
                for key, value in ssh_context.items()
                if key == "source_ip" and isinstance(value, str)
            }
            for key in ("failed_attempts", "successful_logins"):
                attempts = ssh_context.get(key)
                if not isinstance(attempts, list):
                    continue
                details[key] = [
                    {
                        field: attempt[field]
                        for field in ("timestamp", "username")
                        if field in attempt
                        and (
                            attempt[field] is None
                            or isinstance(attempt[field], str)
                        )
                    }
                    for attempt in attempts[:20]
                    if isinstance(attempt, dict)
                ]
            safe_alert["ssh_login_details"] = details

        nginx_state = self.nginx_service_state(report)
        if nginx_state in ("inactive", "failed"):
            with self.app_state.action_lock:
                proposal = self.app_state.pending_action
                proposal_id = (
                    proposal["proposal_id"]
                    if proposal and proposal["service_state"] == nginx_state
                    else None
                )
            action_alert_id = "nginx-action-" + proposal_id if proposal_id else None
            if proposal_id and not any(
                alert.get("id") == action_alert_id for alert in safe_alerts
            ):
                safe_alerts.append(
                    {
                        "id": action_alert_id,
                        "priority": "P2",
                        "title": "Service nginx indisponible",
                        "date": proposal["date"],
                        "count": 1,
                        "evidence": (
                            f"nginx.service est en état {nginx_state}."
                        ),
                        "recommendation": (
                            "Redémarrer nginx uniquement après validation "
                            "explicite."
                        ),
                    }
                )
        if alert_id is not None:
            safe_alerts = [
                alert for alert in safe_alerts if alert["id"] == alert_id
            ]
        metrics = report.get("metrics")
        if not isinstance(metrics, dict):
            metrics = {}
        disk = metrics.get("disk")
        partitions = disk.get("partitions", []) if isinstance(disk, dict) else []
        disk_values = [
            partition.get("usage_percent")
            for partition in partitions
            if isinstance(partition, dict)
            and isinstance(partition.get("usage_percent"), (int, float))
        ]
        incidents = analysis.get("incidents", [])
        safe_incidents = []
        if isinstance(incidents, list):
            safe_incidents = [
                {
                    key: incident[key]
                    for key in ("id", "type", "severity", "status", "title")
                    if key in incident
                }
                for incident in incidents
                if isinstance(incident, dict)
            ]
        return {
            "timestamp": report.get("timestamp"),
            "simulation": False,
            "network_diagnostics": self.app_state.network_last_diagnostics,
            "dns_history": self.app_state.dns_monitor.history[-100:],
            "performance_diagnostics": (
                self.app_state.performance_last_measurement
            ),
            "metrics": {
                "cpu_usage_percent": (
                    metrics.get("cpu", {}).get("usage_percent")
                    if isinstance(metrics.get("cpu"), dict)
                    else None
                ),
                "ram_usage_percent": (
                    metrics.get("memory", {}).get("usage_percent")
                    if isinstance(metrics.get("memory"), dict)
                    else None
                ),
                "disk_usage_percent": (
                    max(disk_values) if disk_values else None
                ),
            },
            "incidents": safe_incidents,
            "available_services": [
                service
                for service in self.monitored_services()
                if self.is_monitored_service(service)
            ][:50],
            "alerts": safe_alerts,
            "dns_history": self.app_state.dns_monitor.history[-100:],
        }

    @staticmethod
    def safe_tool_alert(alert):
        keys = (
            "id",
            "priority",
            "title",
            "date",
            "count",
            "evidence",
            "recommendation",
        )
        result = {
            key: alert[key]
            for key in keys
            if key in alert and isinstance(alert[key], (str, int))
        }
        ssh_login_details = alert.get("ssh_login_details")
        if isinstance(ssh_login_details, dict):
            result["ssh_login_details"] = ssh_login_details
        investigation = alert.get("investigation")
        if isinstance(investigation, dict):
            result["investigation"] = {
                "status": investigation.get("status"),
                "report": investigation.get("report", "")[:2000],
                "tools_used": investigation.get("tools_used", [])[:6],
            }
        proposals = alert.get("existing_action_proposals")
        if isinstance(proposals, list):
            result["existing_action_proposals"] = [
                {"label": proposal["label"]}
                for proposal in proposals[:4]
                if isinstance(proposal, dict)
                and isinstance(proposal.get("label"), str)
            ]
        return result

    def service_status(self, service):
        output, error = self.run_investigation_command(
            [
                "systemctl",
                "show",
                service,
                "--property=LoadState,ActiveState,SubState",
                "--no-pager",
            ]
        )
        if error:
            return error
        fields = {}
        for line in output.splitlines()[:3]:
            name, separator, value = line.partition("=")
            if separator and name in ("LoadState", "ActiveState", "SubState"):
                fields[name.lower()] = self.mask_investigation_text(
                    value,
                    limit=80,
                )
        return {"service": service, "state": fields}

    def service_logs(self, service):
        try:
            result = subprocess.run(
                [
                    "journalctl",
                    "-u",
                    service,
                    "--since=30 minutes ago",
                    "--lines=40",
                    "--no-pager",
                    "--output=json",
                ],
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=8,
            )
        except (OSError, subprocess.SubprocessError):
            return {"error": "Journaux du service indisponibles."}
        if result.returncode != 0:
            return {"error": "Journaux du service indisponibles."}
        entries = []
        for line in result.stdout.splitlines()[-40:]:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            message = event.get("MESSAGE")
            timestamp = event.get("__REALTIME_TIMESTAMP")
            priority = event.get("PRIORITY")
            entries.append(
                {
                    "timestamp": (
                        self.mask_investigation_text(timestamp, limit=32)
                        if isinstance(timestamp, str)
                        else None
                    ),
                    "priority": (
                        self.mask_investigation_text(priority, limit=8)
                        if isinstance(priority, str)
                        else None
                    ),
                    "message": (
                        self.mask_investigation_text(message)
                        if isinstance(message, str)
                        else ""
                    ),
                }
            )
        return {"service": service, "entries": entries}

    def listening_ports(self):
        output, error = self.run_investigation_command(["ss", "-H", "-lntu"])
        if error:
            return error
        listeners = []
        for line in output.splitlines()[:30]:
            columns = line.split()
            if len(columns) < 5:
                continue
            listeners.append(
                {
                    "protocol": self.mask_investigation_text(
                        columns[0],
                        limit=12,
                    ),
                    "state": self.mask_investigation_text(columns[1], limit=20),
                    "local_endpoint": self.mask_investigation_text(
                        columns[4],
                        limit=100,
                    ),
                }
            )
        return {"listeners": listeners}

    def recent_connections(self):
        output, error = self.run_investigation_command(["last", "-i", "-n", "20"])
        if error:
            return error
        entries = []
        for line in output.splitlines()[:20]:
            if not line.strip():
                continue
            fields = line.split(maxsplit=1)
            if fields and fields[0].lower() not in ("wtmp", "btmp"):
                line = "[COMPTE]" + (
                    (" " + fields[1]) if len(fields) > 1 else ""
                )
            entries.append(self.mask_investigation_text(line))
        return {"connections": entries}

    def top_processes(self):
        try:
            collected = self.collect_processes_info()
        except psutil.Error:
            return {"error": "Inventaire des processus indisponible."}
        items = collected.get("items", [])
        safe_items = [
            item
            for item in items
            if isinstance(item, dict)
            and isinstance(item.get("pid"), int)
            and isinstance(item.get("name"), str)
            and isinstance(item.get("cpu_percent"), (int, float))
            and isinstance(item.get("memory_percent"), (int, float))
        ]
        safe_items.sort(
            key=lambda item: (
                item["cpu_percent"],
                item["memory_percent"],
            ),
            reverse=True,
        )
        return {
            "processes": [
                {
                    "pid": item["pid"],
                    "name": self.mask_investigation_text(
                        item["name"],
                        limit=64,
                    ),
                    "cpu_percent": round(item["cpu_percent"], 1),
                    "memory_percent": round(item["memory_percent"], 1),
                }
                for item in safe_items[:10]
            ]
        }
