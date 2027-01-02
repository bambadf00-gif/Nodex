"""Action proposals, SSH proposals, history and approval decisions."""

from datetime import datetime, timezone
import secrets

from fastapi import HTTPException


class ActionProposalService:
    def __init__(
        self,
        *,
        app_state,
        fixed_actions,
        dns_cache_remediation_allowed,
        renewal_allowed,
        repairable_network_interfaces,
        api_network_interface,
        run_linux_helper,
        is_lockable_password_account,
        ssh_proposal_ttl,
        execute_fixed_action,
        add_action_history,
        same_ip,
        ssh_proposal_expired,
        action_history_limit,
        command_audit_callback=None,
    ):
        self.app_state = app_state
        self.fixed_actions = fixed_actions
        self.dns_cache_remediation_allowed = dns_cache_remediation_allowed
        self.renewal_allowed = renewal_allowed
        self.repairable_network_interfaces = repairable_network_interfaces
        self.api_network_interface = api_network_interface
        self.run_linux_helper = run_linux_helper
        self.is_lockable_password_account = is_lockable_password_account
        self.ssh_proposal_ttl = ssh_proposal_ttl
        self.execute_fixed_action = execute_fixed_action
        self.add_action_history = add_action_history
        self.same_ip = same_ip
        self.ssh_proposal_expired = ssh_proposal_expired
        self.action_history_limit = action_history_limit
        self.command_audit_callback = command_audit_callback

    def add_history(self, date, decision, result, status):
        with self.app_state.action_lock:
            self.app_state.action_history.append(
                {
                    "date": date,
                    "decision": decision,
                    "result": result,
                    "status": status,
                }
            )
            del self.app_state.action_history[:-self.action_history_limit]
            return list(self.app_state.action_history)

    def attach(self, alerts):
        with self.app_state.action_lock:
            for alert in alerts:
                action_type = alert.get("action_type")
                context = alert.get("agent_context") or {}
                if (
                    alert.get("kind") == "dns"
                    or (
                        isinstance(context, dict)
                        and context.get("kind") == "dns"
                    )
                ):
                    if self.dns_cache_remediation_allowed():
                        pending = self.app_state.pending_actions.get(alert["id"])
                        if pending is None:
                            pending = {
                                "proposal_id": secrets.token_urlsafe(24),
                                "action_type": "dns_flush_cache",
                                "parameters": {},
                                "date": datetime.now(timezone.utc).isoformat(),
                                "reason": alert.get("recommendation")
                                or "Remédiation DNS approuvée.",
                            }
                            self.app_state.pending_actions[alert["id"]] = pending
                        alert["action"] = {
                            "proposal_id": pending["proposal_id"],
                            "command": "Vidage du cache DNS via resolvectl",
                        }
                    continue
                if (
                    alert.get("kind") == "dhcp"
                    or (
                        isinstance(alert.get("agent_context"), dict)
                        and alert["agent_context"].get("kind") == "dhcp"
                    )
                ):
                    context = alert.get("agent_context") or {}
                    interface = (
                        context.get("interface")
                        if isinstance(context, dict)
                        else None
                    )
                    if interface and self.renewal_allowed(interface):
                        pending = self.app_state.pending_actions.get(alert["id"])
                        if pending is None:
                            pending = {
                                "proposal_id": secrets.token_urlsafe(24),
                                "action_type": "dhcp_renew",
                                "parameters": {"interface": interface},
                                "date": datetime.now(timezone.utc).isoformat(),
                                "reason": alert.get("recommendation")
                                or "Renouvellement DHCP approuvé.",
                            }
                            self.app_state.pending_actions[alert["id"]] = pending
                        alert["action"] = {
                            "proposal_id": pending["proposal_id"],
                            "command": (
                                f"Renouvellement DHCP autorisé pour {interface}"
                            ),
                        }
                    continue
                if action_type == "network_reconfigure":
                    context = alert.get("agent_context")
                    interface = (
                        context.get("interface")
                        if isinstance(context, dict)
                        else None
                    )
                    if (
                        not isinstance(interface, str)
                        or interface not in self.repairable_network_interfaces()
                        or interface == self.api_network_interface()
                    ):
                        continue
                    pending = self.app_state.pending_actions.get(alert["id"])
                    if pending is None:
                        pending = {
                            "proposal_id": secrets.token_urlsafe(24),
                            "action_type": "network_reconfigure",
                            "parameters": {"interface": interface},
                            "date": datetime.now(timezone.utc).isoformat(),
                            "reason": alert.get("recommendation")
                            or "Reconfiguration réseau approuvée.",
                        }
                        self.app_state.pending_actions[alert["id"]] = pending
                    alert["action"] = {
                        "proposal_id": pending["proposal_id"],
                        "command": (
                            "sudo -n /usr/bin/networkctl "
                            f"reconfigure {interface}"
                        ),
                    }
                    continue
                fixed_action = self.fixed_actions.get(action_type)
                if fixed_action is None:
                    continue
                command, _ = fixed_action
                if alert.get("action"):
                    continue
                pending = self.app_state.pending_actions.get(alert["id"])
                if pending is None:
                    pending = {
                        "proposal_id": secrets.token_urlsafe(24),
                        "action_type": action_type,
                        "date": datetime.now(timezone.utc).isoformat(),
                        "reason": alert.get("recommendation")
                        or "Action réseau approuvée.",
                    }
                    self.app_state.pending_actions[alert["id"]] = pending
                alert["action"] = {
                    "proposal_id": pending["proposal_id"],
                    "command": command,
                }
        self.attach_ssh(alerts)

    def attach_ssh(self, alerts):
        ssh_alerts = [
            alert
            for alert in alerts
            if alert.get("kind") == "ssh_success_after_failures"
            and isinstance(alert.get("agent_context"), dict)
        ]
        active_prefixes = {alert["id"] + ":" for alert in ssh_alerts}
        with self.app_state.action_lock:
            stale_keys = [
                key
                for key, pending in self.app_state.pending_actions.items()
                if pending.get("action_type")
                in (
                    "ssh_terminate_session",
                    "ssh_block_ip",
                    "ssh_lock_password",
                )
                and not any(key.startswith(prefix) for prefix in active_prefixes)
            ]
            for key in stale_keys:
                del self.app_state.pending_actions[key]
        if not ssh_alerts:
            return
        helper_status, helper_result = self.run_linux_helper(["check-helper"])
        helper_available = helper_status == "success" and helper_result == "ready"
        firewall = None
        firewall_error = helper_result or "Helper root indisponible."
        if helper_available:
            firewall_status, firewall_result = self.run_linux_helper(
                ["detect-firewall"]
            )
            if (
                firewall_status == "success"
                and firewall_result in ("ufw", "nftables")
            ):
                firewall = firewall_result
                firewall_error = None
            else:
                firewall_error = (
                    firewall_result or "Détection du pare-feu impossible."
                )
        for alert in ssh_alerts:
            context = alert.get("agent_context")
            source_ip = context.get("source_ip")
            successful_logins = context.get("successful_logins")
            username = (
                successful_logins[-1].get("username")
                if isinstance(successful_logins, list)
                and successful_logins
                and isinstance(successful_logins[-1], dict)
                else None
            )
            proposals = []
            unavailable = []
            if not isinstance(source_ip, str):
                unavailable.append("IP source non reconnue; blocage impossible.")
            elif firewall is None:
                unavailable.append(
                    firewall_error
                    or "Aucun UFW actif ou pare-feu nftables disponible."
                )
            else:
                proposals.append(
                    self.ssh_proposal(
                        alert,
                        "ssh_block_ip",
                        "Bloquer cette IP pendant 2 minutes",
                        f"IP : {source_ip}",
                        {"source_ip": source_ip, "firewall": firewall},
                        warning=(
                            "Ne valide pas si cette adresse est celle de "
                            "ton accès SSH."
                        ),
                    )
                )
            if not isinstance(username, str):
                unavailable.append("Compte SSH non identifié.")
            elif not helper_available:
                unavailable.append(firewall_error)
            elif not self.is_lockable_password_account(username):
                unavailable.append(
                    "Verrouillage indisponible pour ce compte système."
                )
            else:
                proposals.append(
                    self.ssh_proposal(
                        alert,
                        "ssh_lock_password",
                        "Verrouiller le mot de passe",
                        f"Compte : {username}",
                        {"username": username},
                        warning=(
                            "Les connexions SSH par clé publique resteront "
                            "possibles."
                        ),
                    )
                )
                session_status, session_result = (
                    self.run_linux_helper(
                        [
                            "find-ssh-session",
                            "--username",
                            username,
                            "--source-ip",
                            source_ip,
                        ],
                        timeout=10,
                    )
                    if isinstance(source_ip, str)
                    else ("failed", "")
                )
                session_id = (
                    session_result
                    if session_status == "success"
                    and session_result.isdigit()
                    else None
                )
                if session_status != "success":
                    unavailable.append(
                        session_result
                        or "Vérification de la session SSH indisponible."
                    )
                elif session_id is None:
                    unavailable.append(
                        "Aucune session SSH active unique ne correspond à "
                        "cette alerte."
                    )
                if session_id is not None:
                    proposals.append(
                        self.ssh_proposal(
                            alert,
                            "ssh_terminate_session",
                            "Terminer cette session SSH",
                            (
                                f"Compte : {username} · IP : {source_ip} "
                                f"· session : {session_id}"
                            ),
                            {
                                "session_id": session_id,
                                "username": username,
                                "source_ip": source_ip,
                            },
                        )
                    )
            alert["ssh_actions"] = proposals
            alert["ssh_action_unavailable"] = unavailable
            active_types = {proposal["action_type"] for proposal in proposals}
            prefix = alert["id"] + ":"
            with self.app_state.action_lock:
                stale_keys = [
                    key
                    for key, pending in self.app_state.pending_actions.items()
                    if key.startswith(prefix)
                    and (
                        pending.get("action_type") not in active_types
                        or pending.get("alert_date") != alert["date"]
                    )
                ]
                for key in stale_keys:
                    del self.app_state.pending_actions[key]

    def ssh_proposal(
        self,
        alert,
        action_type,
        label,
        target,
        parameters,
        warning=None,
    ):
        key = f"{alert['id']}:{action_type}"
        with self.app_state.action_lock:
            pending = self.app_state.pending_actions.get(key)
            expired = (
                pending is not None
                and self.ssh_proposal_expired(pending)
            )
            if (
                pending is None
                or expired
                or pending.get("alert_date") != alert["date"]
                or pending.get("parameters") != parameters
            ):
                pending = {
                    "proposal_id": secrets.token_urlsafe(24),
                    "action_type": action_type,
                    "parameters": parameters,
                    "alert_date": alert["date"],
                    "date": datetime.now(timezone.utc).isoformat(),
                    "reason": alert.get("recommendation")
                    or "Action SSH approuvée.",
                }
                self.app_state.pending_actions[key] = pending
        result = {
            "proposal_id": pending["proposal_id"],
            "action_type": action_type,
            "label": label,
            "target": target,
        }
        if warning:
            result["warning"] = warning
        return result

    def proposal_expired(self, pending):
        try:
            created_at = datetime.fromisoformat(pending["date"])
        except (KeyError, TypeError, ValueError):
            return True
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        return (
            datetime.now(timezone.utc) - created_at.astimezone(timezone.utc)
            > self.ssh_proposal_ttl
        )

    def decide(self, proposal_id, decision, protected_admin_ip=None):
        with self.app_state.action_lock:
            pending = self.app_state.pending_action
            pending_alert_id = None
            if pending is None or not secrets.compare_digest(
                proposal_id,
                pending["proposal_id"],
            ):
                for alert_id, candidate in self.app_state.pending_actions.items():
                    if secrets.compare_digest(
                        proposal_id,
                        candidate["proposal_id"],
                    ):
                        pending = candidate
                        pending_alert_id = alert_id
                        break
            if pending is None or self.app_state.action_in_progress:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "La proposition n'est plus en attente ou a déjà été "
                        "utilisée."
                    ),
                )
            if (
                pending.get("action_type")
                in (
                    "ssh_terminate_session",
                    "ssh_block_ip",
                    "ssh_lock_password",
                )
                and self.ssh_proposal_expired(pending)
            ):
                if pending_alert_id is not None:
                    del self.app_state.pending_actions[pending_alert_id]
                raise HTTPException(
                    status_code=409,
                    detail="La proposition SSH a expiré; recharge l’alerte.",
                )
            if pending_alert_id is not None:
                del self.app_state.pending_actions[pending_alert_id]
            elif (
                self.app_state.pending_action is not None
                and secrets.compare_digest(
                    proposal_id,
                    self.app_state.pending_action["proposal_id"],
                )
            ):
                self.app_state.pending_action = None
            safety_refusal = (
                decision == "approve"
                and pending.get("action_type") == "ssh_block_ip"
                and self.same_ip(
                    protected_admin_ip,
                    pending.get("parameters", {}).get("source_ip"),
                )
            )
            if decision == "approve" and not safety_refusal:
                self.app_state.action_in_progress = True
            elif pending_alert_id is None:
                self.app_state.suppressed_nginx_state = pending["service_state"]
        date = datetime.now(timezone.utc).isoformat()
        if decision == "reject" or safety_refusal:
            result = (
                "Blocage refusé : l’IP cible correspond à l’adresse de "
                "l’administrateur. Aucune commande n’a été exécutée."
                if safety_refusal
                else "Action refusée; aucune commande n'a été exécutée."
            )
            action_history = self.add_action_history(
                date,
                "refused",
                result,
                "refused",
            )
            return {
                "proposal_id": proposal_id,
                "decision": "refused",
                "status": "refused",
                "result": result,
                "date": date,
                "action_history": action_history,
            }
        try:
            status, result = self.execute_fixed_action(
                pending.get("action_type", "nginx_restart"),
                pending.get("parameters"),
            )
            if self.command_audit_callback is not None:
                action_type = pending.get("action_type", "nginx_restart")
                fixed = self.fixed_actions.get(action_type)
                command = fixed[0] if fixed else action_type
                parameters = pending.get("parameters", {})
                if parameters:
                    command += " " + " ".join(
                        f"{key}={value}" for key, value in parameters.items()
                    )
                self.command_audit_callback(
                    "action",
                    command,
                    status,
                    pending.get("reason")
                    or "Action approuvée par l'administrateur.",
                )
            action_history = self.add_action_history(
                date,
                "approved",
                result,
                status,
            )
        finally:
            with self.app_state.action_lock:
                self.app_state.action_in_progress = False
        return {
            "proposal_id": proposal_id,
            "decision": "approved",
            "status": status,
            "result": result,
            "date": date,
            "action_history": action_history,
        }
