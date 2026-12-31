"""Explicitly policy-gated DNS cache and resolver remediation."""

import os
import shutil
import subprocess


def dns_cache_remediation_allowed():
    policy = os.environ.get("NODEX_DNS_CACHE_REMEDIATION", "").strip().lower()
    if not policy:
        try:
            policy = open(
                "/etc/nodex/dns_cache_remediation",
                encoding="utf-8",
            ).read().strip().lower()
        except OSError:
            policy = ""
    return policy in (
        "1",
        "true",
        "yes",
    )


def flush_dns_cache(interface=None, timeout=20):
    if not dns_cache_remediation_allowed():
        return "failed", "Vidage DNS désactivé par la politique administrateur."
    resolvectl = shutil.which("resolvectl")
    if resolvectl is not None:
        try:
            result = subprocess.run(
                [resolvectl, "flush-caches"],
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=timeout,
                env={"LANG": "C", "LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError):
            return "failed", "Vidage DNS impossible."
        if result.returncode == 0:
            return "success", "Cache DNS vidé avec resolvectl."
        return "failed", "resolvectl a refusé le vidage du cache DNS."

    systemd_resolve = shutil.which("systemd-resolve")
    if systemd_resolve is not None:
        try:
            result = subprocess.run(
                [systemd_resolve, "--flush-caches"],
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=timeout,
                env={"LANG": "C", "LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError):
            return "failed", "Vidage DNS impossible."
        if result.returncode == 0:
            return "success", "Cache DNS vidé."
        return "failed", "Le résolveur a refusé le vidage du cache DNS."
    return "failed", "Aucun résolveur local autorisé n'est disponible."
