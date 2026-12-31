"""Environment allowlists, interface policy and investigation masking."""

import ipaddress
import os
import re
import subprocess


class SystemUtilityService:
    def __init__(
        self,
        *,
        network_interface_regex,
        investigation_ip_pattern,
    ):
        self.network_interface_regex = network_interface_regex
        self.investigation_ip_pattern = investigation_ip_pattern

    def monitored_services(self):
        configured = os.environ.get("NODEX_MONITORED_SERVICES", "")
        services = [
            service.strip()
            for service in configured.split(",")
            if service.strip()
        ]
        if "nginx.service" not in services:
            services.append("nginx.service")
        return services

    def repairable_network_interfaces(self):
        configured = os.environ.get("NODEX_REPAIRABLE_INTERFACES", "")
        if not configured:
            try:
                configured = open(
                    "/etc/nodex/repairable_interfaces",
                    encoding="utf-8",
                ).read()
            except OSError:
                configured = ""
        api_interface = self.api_network_interface()
        return [
            name
            for name in (item.strip() for item in configured.split(","))
            if name
            and self.network_interface_regex.fullmatch(name)
            and name != api_interface
            and name != "lo"
        ]

    @staticmethod
    def api_network_interface():
        configured = os.environ.get("NODEX_API_INTERFACE", "").strip()
        if configured:
            return configured
        try:
            return open(
                "/etc/nodex/api_interface",
                encoding="utf-8",
            ).read().strip()
        except OSError:
            return ""

    def is_monitored_service(self, service):
        return (
            isinstance(service, str)
            and len(service) <= 128
            and re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,127}",
                service,
            )
            is not None
            and service in self.monitored_services()
        )

    def mask_investigation_text(self, value, limit=500):
        text = "".join(
            character
            for character in str(value)
            if character.isprintable() or character == "\t"
        )

        def mask_address(match):
            candidate = match.group(0)
            try:
                ipaddress.ip_address(candidate.strip("[]"))
            except ValueError:
                return candidate
            return "[IP]"

        text = self.investigation_ip_pattern.sub(mask_address, text)
        text = re.sub(
            r"(?i)\b((?:user(?:name)?|account)\s*[=:]\s*)[^\s,;]+",
            r"\1[COMPTE]",
            text,
        )
        text = re.sub(
            r"(?i)\b(user|account)\s+[A-Za-z0-9_.-]+(?=\s*(?:\(|,|$))",
            r"\1 [COMPTE]",
            text,
        )
        text = re.sub(
            r"(?i)\b(for\s+(?:invalid user\s+)?)[A-Za-z0-9_.-]+(?=\s+from\b)",
            r"\1[COMPTE]",
            text,
        )
        text = re.sub(
            r"(?i)\b(password|token|secret|api[_-]?key)\s*[=:]\s*\S+",
            r"\1=[MASQUÉ]",
            text,
        )
        return text[:limit]

    @staticmethod
    def run_investigation_command(arguments):
        try:
            result = subprocess.run(
                arguments,
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=8,
            )
        except (OSError, subprocess.SubprocessError):
            return None, {"error": "Outil de diagnostic indisponible."}
        if result.returncode != 0:
            return None, {"error": "Outil de diagnostic indisponible."}
        return result.stdout, None
