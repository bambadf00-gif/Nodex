"""Allowlisted action execution and root-helper transport."""

import ipaddress
import json
import subprocess
import time


class ActionExecutorService:
    def __init__(
        self,
        *,
        validate_action_request,
        fixed_actions,
        execute_nginx_restart,
        dns_cache_remediation_allowed,
        api_network_interface,
        dns_monitor,
        renewal_allowed,
        collect_data_report,
        collect_dhcp,
        correlate_dhcp,
        repairable_network_interfaces,
        network_interface_regex,
        linux_helper_path,
        run_linux_helper_callback=None,
        execute_linux_action_callback=None,
    ):
        self.validate_action_request = validate_action_request
        self.fixed_actions = fixed_actions
        self.execute_nginx_restart = execute_nginx_restart
        self.dns_cache_remediation_allowed = dns_cache_remediation_allowed
        self.api_network_interface = api_network_interface
        self.dns_monitor = dns_monitor
        self.renewal_allowed = renewal_allowed
        self.collect_data_report = collect_data_report
        self.collect_dhcp = collect_dhcp
        self.correlate_dhcp = correlate_dhcp
        self.repairable_network_interfaces = repairable_network_interfaces
        self.network_interface_regex = network_interface_regex
        self.linux_helper_path = linux_helper_path
        self.run_linux_helper_callback = run_linux_helper_callback
        self.execute_linux_action_callback = execute_linux_action_callback

    def run_linux_helper(self, arguments, timeout=15):
        if self.run_linux_helper_callback is not None:
            return self.run_linux_helper_callback(arguments, timeout=timeout)
        argv = ["/usr/bin/sudo", "-n", self.linux_helper_path, *arguments]
        try:
            result = subprocess.run(
                argv,
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return "failed", "Helper Linux indisponible; aucune action exécutée."
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            if result.returncode != 0 and not result.stdout.strip():
                return (
                    "failed",
                    "Helper Linux indisponible ou droits sudo manquants.",
                )
            return "failed", "Réponse du helper invalide; résultat non confirmé."
        if (
            isinstance(payload, dict)
            and payload.get("status") == "success"
            and isinstance(payload.get("result"), str)
            and result.returncode == 0
        ):
            return "success", payload["result"][:300]
        if (
            isinstance(payload, dict)
            and payload.get("status") == "failed"
            and isinstance(payload.get("result"), str)
        ):
            return "failed", payload["result"][:300]
        return "failed", "Action refusée par le helper Linux."

    def execute_fixed_action(self, action_type, parameters=None):
        try:
            validated = self.validate_action_request(action_type, parameters)
        except ValueError as error:
            return "failed", f"{error}; aucune action exécutée."
        action_type = validated["action_type"]
        parameters = validated["parameters"]
        if action_type == "nginx_restart":
            return self.execute_nginx_restart()
        if action_type == "network_reconfigure":
            return self.execute_network_reconfigure(parameters)
        if action_type == "dhcp_renew":
            return self.execute_dhcp_renew(parameters)
        if action_type == "dns_flush_cache":
            return self.execute_dns_flush(parameters)
        if action_type in (
            "ssh_terminate_session",
            "ssh_block_ip",
            "ssh_lock_password",
        ):
            executor = (
                self.execute_linux_action_callback
                or self.execute_linux_action
            )
            return executor(action_type, parameters)
        _, argv = self.fixed_actions[action_type]
        try:
            result = subprocess.run(
                argv,
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            return "failed", "Diagnostic indisponible; sortie masquée."
        if result.returncode == 0:
            return "success", "Diagnostic exécuté; sortie masquée."
        return "failed", "Diagnostic en échec; sortie masquée."

    def execute_dns_flush(self, parameters=None):
        if not self.dns_cache_remediation_allowed():
            return "failed", "Vidage DNS désactivé par la politique."
        status, result = self.run_linux_helper(
            ["flush-dns-cache"],
            timeout=30,
        )
        if status != "success":
            return "failed", result
        time.sleep(2)
        interface = self.api_network_interface() or None
        measurement = self.dns_monitor.run(interface=interface)
        diagnosis = measurement["diagnosis"]
        if diagnosis["priority"] in ("P4",):
            return "success", "Résolu : DNS fonctionnel après vidage du cache."
        return "failed", "Non résolu : anomalie DNS toujours présente après vidage."

    def execute_dhcp_renew(self, parameters):
        if not isinstance(parameters, dict):
            return "failed", "Interface absente; aucune action exécutée."
        interface = parameters.get("interface")
        if (
            not isinstance(interface, str)
            or not self.network_interface_regex.fullmatch(interface)
            or not self.renewal_allowed(interface)
        ):
            return "failed", "Interface DHCP non autorisée; aucune action exécutée."
        status, result = self.run_linux_helper(
            ["renew-dhcp", "--interface", interface],
            timeout=30,
        )
        if status != "success":
            return "failed", "Non résolu : renouvellement DHCP refusé ou échoué."
        time.sleep(2)
        try:
            self.collect_data_report()
        except Exception:
            return "failed", "Non résolu : vérification DHCP impossible."
        dhcp = self.collect_dhcp(interface)
        diagnosis = self.correlate_dhcp(dhcp)
        if (
            diagnosis["priority"] in ("P4",)
            and self._has_valid_ipv4(diagnosis["addresses"])
            and diagnosis["gateway"]
        ):
            return "success", f"Résolu : DHCP renouvelé sur {interface}."
        if (
            self._has_valid_ipv4(diagnosis["addresses"])
            and diagnosis["gateway"]
        ):
            return "success", f"Résolu : adresse et passerelle présentes sur {interface}."
        return "failed", "Non résolu : adresse ou passerelle DHCP toujours absente."

    def execute_network_reconfigure(self, parameters):
        if not isinstance(parameters, dict):
            return "failed", "Interface absente; aucune action exécutée."
        interface = parameters.get("interface")
        if (
            not isinstance(interface, str)
            or not self.network_interface_regex.fullmatch(interface)
            or interface not in self.repairable_network_interfaces()
            or interface == self.api_network_interface()
        ):
            return "failed", "Interface non autorisée; aucune action exécutée."
        status, result = self.run_linux_helper(
            ["reconfigure-interface", "--interface", interface],
            timeout=30,
        )
        if status != "success":
            return "failed", "Non résolu : reconfiguration refusée ou échouée."
        try:
            report = self.collect_data_report()
        except Exception:
            return "failed", "Non résolu : vérification de l’adresse impossible."
        network = report.get("network")
        if network is None:
            metrics = report.get("metrics")
            network = metrics.get("network") if isinstance(metrics, dict) else None
        interfaces = network.get("interfaces") if isinstance(network, dict) else None
        if not isinstance(interfaces, list):
            return "failed", "Non résolu : données réseau indisponibles."
        for item in interfaces:
            if not isinstance(item, dict) or item.get("name") != interface:
                continue
            ipv4_addresses = item.get("ipv4_addresses")
            gateway = item.get("gateway")
            has_ipv4 = (
                isinstance(ipv4_addresses, list)
                and any(
                    isinstance(address, str) and address
                    for address in ipv4_addresses
                )
            )
            if has_ipv4 and gateway:
                return "success", (
                    f"Résolu : {interface} possède une adresse IPv4 "
                    "et une passerelle."
                )
            return "failed", (
                "Non résolu : adresse IPv4 ou passerelle toujours absente."
            )
        return "failed", "Non résolu : interface introuvable après reconfiguration."

    def execute_linux_action(self, action_type, parameters):
        if not isinstance(parameters, dict):
            return "failed", "Paramètres d’action absents; aucune action exécutée."
        if action_type == "ssh_terminate_session":
            required = ("session_id", "username", "source_ip")
            if any(not isinstance(parameters.get(key), str) for key in required):
                return "failed", "Cible de session invalide; aucune action exécutée."
            helper_args = [
                "terminate-session",
                "--session-id",
                parameters["session_id"],
                "--username",
                parameters["username"],
                "--source-ip",
                parameters["source_ip"],
            ]
        elif action_type == "ssh_block_ip":
            source_ip = parameters.get("source_ip")
            if not isinstance(source_ip, str):
                return "failed", "Cible IP invalide; aucune action exécutée."
            helper_args = ["block-ssh-ip", "--source-ip", source_ip]
        elif action_type == "ssh_lock_password":
            username = parameters.get("username")
            if not isinstance(username, str):
                return "failed", "Compte invalide; aucune action exécutée."
            helper_args = ["lock-password", "--username", username]
        else:
            return "failed", "Action SSH non autorisée."
        return self.run_linux_helper(helper_args, timeout=30)

    @staticmethod
    def _has_valid_ipv4(addresses):
        for address in addresses or []:
            try:
                parsed = ipaddress.ip_address(address)
                if parsed.version == 4 and not parsed.is_link_local:
                    return True
            except ValueError:
                continue
        return False
