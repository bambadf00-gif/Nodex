"""SSH, password, DNS, network and DHCP root actions."""

import ipaddress
import os
import re

try:
    import pwd
except ImportError:
    pwd = None

try:
    from .helper_core import (
        HelperError,
        INTERFACE,
        USERNAME,
        run,
        session_properties,
        validated_ip,
        validated_username,
    )
except ImportError:
    from helper_core import (
        HelperError,
        INTERFACE,
        USERNAME,
        run,
        session_properties,
        validated_ip,
        validated_username,
    )


def find_ssh_session(username, source_ip, run_func=run):
    username = validated_username(username)
    address = validated_ip(source_ip)
    result = run_func(["/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager"])
    if result.returncode != 0:
        return None
    matches = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[2] != username:
            continue
        session_id = fields[0]
        if not re.fullmatch(r"[0-9]{1,12}", session_id):
            continue
        properties = session_properties(session_id, run_func)
        try:
            remote_address = ipaddress.ip_address(properties.get("RemoteHost", ""))
        except ValueError:
            continue
        if properties.get("Remote") == "yes" and properties.get("Name") == username and remote_address == address:
            matches.append(session_id)
    return matches[0] if len(matches) == 1 else None


def terminate_ssh_session(
    session_id,
    username,
    source_ip,
    run_func=run,
    session_properties_func=session_properties,
):
    username = validated_username(username)
    address = validated_ip(source_ip)
    properties = session_properties_func(session_id, run_func)
    try:
        remote_address = ipaddress.ip_address(properties.get("RemoteHost", ""))
    except ValueError as error:
        raise HelperError("La session ne correspond plus à une IP SSH valide.") from error
    if properties.get("Remote") != "yes" or properties.get("Name") != username or remote_address != address:
        raise HelperError("La session ne correspond plus à l’alerte.")
    result = run_func(["/usr/bin/loginctl", "terminate-session", session_id])
    if result.returncode != 0:
        raise HelperError("La terminaison de la session a échoué.")
    return "Session SSH terminée."


def is_lockable_password_account(username):
    if pwd is None or not isinstance(username, str) or not USERNAME.fullmatch(username):
        return False
    try:
        account = pwd.getpwnam(username)
    except KeyError:
        return False
    return account.pw_uid >= 1000 and username not in ("root", "nobody")


def lock_password(username, run_func=run):
    username = validated_username(username)
    if not is_lockable_password_account(username):
        raise HelperError("Compte introuvable, système ou non pris en charge.")
    status = run_func(["/usr/bin/passwd", "-S", username])
    if status.returncode != 0:
        raise HelperError("Impossible de vérifier l’état du mot de passe.")
    fields = status.stdout.split()
    if len(fields) < 2:
        raise HelperError("État du mot de passe illisible.")
    if fields[1] == "L":
        raise HelperError("Le mot de passe est déjà verrouillé.")
    if fields[1] not in ("P", "NP"):
        raise HelperError("État du mot de passe non pris en charge.")
    locked = run_func(["/usr/bin/passwd", "-l", username])
    if locked.returncode != 0:
        raise HelperError("Le verrouillage du mot de passe a échoué.")
    return "Mot de passe verrouillé. L’authentification SSH par clé publique peut encore fonctionner."


def flush_dns_cache(run_func=run):
    policy = os.environ.get("NODEX_DNS_CACHE_REMEDIATION", "").strip().lower()
    if not policy:
        try:
            policy = open("/etc/nodex/dns_cache_remediation", encoding="utf-8").read().strip().lower()
        except OSError:
            policy = ""
    if policy not in ("1", "true", "yes"):
        raise HelperError("Vidage DNS désactivé par la politique.")
    candidates = ("~/usr/bin/resolvectl", "/usr/bin/resolvectl", "/usr/sbin/resolvectl", "/usr/bin/systemd-resolve")
    for executable in candidates:
        if executable.startswith("~/"):
            continue
        if not os.path.isfile(executable):
            continue
        arguments = [executable, "flush-caches"] if executable.endswith("resolvectl") else [executable, "--flush-caches"]
        result = run_func(arguments, timeout=20)
        if result.returncode == 0:
            return "Cache DNS vidé."
    raise HelperError("Aucun résolveur local disponible ou vidage refusé.")


def _allowlist(environment_name, file_name):
    configured = os.environ.get(environment_name, "")
    if not configured:
        try:
            configured = open(file_name, encoding="utf-8").read()
        except OSError:
            configured = ""
    return {name.strip() for name in configured.split(",") if name.strip()}


def reconfigure_interface(interface, run_func=run):
    if not isinstance(interface, str) or not INTERFACE.fullmatch(interface):
        raise HelperError("Interface invalide.")
    repairable = _allowlist("NODEX_REPAIRABLE_INTERFACES", "/etc/nodex/repairable_interfaces")
    api_interface = os.environ.get("NODEX_API_INTERFACE", "").strip()
    if not api_interface:
        try:
            api_interface = open("/etc/nodex/api_interface", encoding="utf-8").read().strip()
        except OSError:
            api_interface = ""
    if interface not in repairable:
        raise HelperError("Interface absente de la liste autorisée.")
    if interface == api_interface:
        raise HelperError("L’interface portant l’API ne peut pas être reconfigurée.")
    result = run_func(["/usr/bin/networkctl", "reconfigure", interface], timeout=30)
    if result.returncode != 0:
        raise HelperError("networkctl a refusé la reconfiguration.")
    return f"Reconfiguration demandée pour {interface}."


def renew_dhcp_interface(interface, run_func=run):
    if not isinstance(interface, str) or not INTERFACE.fullmatch(interface):
        raise HelperError("Interface invalide.")
    renewable = _allowlist("NODEX_DHCP_RENEW_INTERFACES", "/etc/nodex/dhcp_renew_interfaces")
    api_interface = os.environ.get("NODEX_API_INTERFACE", "").strip()
    if not api_interface:
        try:
            api_interface = open("/etc/nodex/api_interface", encoding="utf-8").read().strip()
        except OSError:
            api_interface = ""
    if interface not in renewable:
        raise HelperError("Interface absente de la politique DHCP autorisée.")
    if interface == api_interface:
        raise HelperError("L’interface portant l’API ne peut pas renouveler son DHCP.")
    if os.path.isfile("/usr/bin/networkctl"):
        result = run_func(["/usr/bin/networkctl", "renew", interface], timeout=30)
    elif os.path.isfile("/usr/bin/nmcli"):
        result = run_func(["/usr/bin/nmcli", "device", "reapply", interface], timeout=30)
    else:
        raise HelperError("Aucun gestionnaire DHCP pris en charge n’est disponible.")
    if result.returncode != 0:
        raise HelperError("Renouvellement DHCP refusé.")
    return f"Renouvellement DHCP demandé pour {interface}."
