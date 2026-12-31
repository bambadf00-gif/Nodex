#!/usr/bin/python3
"""Root-side allowlisted executor for NODEX SSH response actions."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys

try:
    import pwd
except ImportError:
    pwd = None


_SESSION_ID = re.compile(r"^[0-9]{1,12}$")
_USERNAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$")
_NFT_TABLE = ("inet", "nodex_agent")
_INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


class HelperError(RuntimeError):
    """Raised when a fixed action cannot be safely completed."""


def _run(argv, timeout=15):
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise HelperError("Commande système indisponible.") from error
    return result


def _validated_ip(value):
    if not isinstance(value, str):
        raise HelperError("Adresse IP invalide.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise HelperError("Adresse IP invalide.") from error
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_multicast
        or address.is_link_local
    ):
        raise HelperError("Cette adresse IP ne peut pas être bloquée.")
    return address


def _validated_username(value):
    if (
        not isinstance(value, str)
        or not _USERNAME.fullmatch(value)
        or value in ("root", "nobody")
    ):
        raise HelperError("Compte invalide ou protégé.")
    return value


def _session_properties(session_id):
    if not isinstance(session_id, str) or not _SESSION_ID.fullmatch(session_id):
        raise HelperError("Identifiant de session invalide.")
    result = _run(
        [
            "/usr/bin/loginctl",
            "show-session",
            session_id,
            "--property=Name",
            "--property=RemoteHost",
            "--property=Remote",
        ]
    )
    if result.returncode != 0:
        raise HelperError("La session SSH n’existe plus.")
    properties = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            properties[key] = value
    return properties


def find_ssh_session(username, source_ip):
    """Return a unique active loginctl session for this user and source IP."""
    username = _validated_username(username)
    address = _validated_ip(source_ip)
    result = _run(
        ["/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager"]
    )
    if result.returncode != 0:
        return None

    matches = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[2] != username:
            continue
        session_id = fields[0]
        if not _SESSION_ID.fullmatch(session_id):
            continue
        properties = _session_properties(session_id)
        try:
            remote_address = ipaddress.ip_address(properties.get("RemoteHost", ""))
        except ValueError:
            continue
        if (
            properties.get("Remote") == "yes"
            and properties.get("Name") == username
            and remote_address == address
        ):
            matches.append(session_id)
    return matches[0] if len(matches) == 1 else None


def detect_firewall():
    """Return an active supported SSH firewall, or None."""
    for path in ("/usr/sbin/nft", "/usr/bin/nft"):
        if not os.path.isfile(path):
            continue
        result = _run([path, "list", "ruleset"])
        if result.returncode == 0:
            return "nftables"

    for path in ("/usr/sbin/ufw", "/usr/bin/ufw"):
        if not os.path.isfile(path):
            continue
        result = _run([path, "status"])
        if result.returncode == 0 and "status: active" in result.stdout.casefold():
            return "ufw"
    return None


def _ufw_runtime_block(address):
    ufw = next(
        (
            path
            for path in ("/usr/sbin/ufw", "/usr/bin/ufw")
            if os.path.isfile(path)
        ),
        None,
    )
    iptables_name = "iptables" if address.version == 4 else "ip6tables"
    iptables = next(
        (
            path
            for path in (
                f"/usr/sbin/{iptables_name}",
                f"/usr/bin/{iptables_name}",
            )
            if os.path.isfile(path)
        ),
        None,
    )
    systemd_run = next(
        (
            path
            for path in ("/usr/bin/systemd-run", "/bin/systemd-run")
            if os.path.isfile(path)
        ),
        None,
    )
    if ufw is None or iptables is None or systemd_run is None:
        raise HelperError("UFW, iptables ou systemd-run est indisponible.")

    status = _run([ufw, "status"])
    if status.returncode != 0 or "status: active" not in status.stdout.casefold():
        raise HelperError("UFW n’est pas actif.")
    comment = "nodex-ssh-" + secrets.token_hex(8)
    rule = [
        "-s",
        str(address),
        "-p",
        "tcp",
        "--dport",
        "22",
        "-m",
        "comment",
        "--comment",
        comment,
        "-j",
        "DROP",
    ]
    added = _run([iptables, "-w", "-I", "INPUT", "1", *rule])
    if added.returncode != 0:
        raise HelperError("Le pare-feu a refusé la règle temporaire.")

    timer = _run(
        [
            systemd_run,
            "--quiet",
            "--collect",
            "--unit=nodex-ssh-unblock-" + secrets.token_hex(8),
            "--on-active=120s",
            iptables,
            "-w",
            "-D",
            "INPUT",
            *rule,
        ]
    )
    if timer.returncode != 0:
        try:
            rollback = _run([iptables, "-w", "-D", "INPUT", *rule])
        except HelperError as error:
            raise HelperError(
                "Expiration impossible et règle non retirée; intervention "
                "administrateur nécessaire."
            ) from error
        if rollback.returncode != 0:
            raise HelperError(
                "Expiration impossible et règle non retirée; intervention "
                "administrateur nécessaire."
            )
        raise HelperError("Impossible de programmer la fin du blocage.")
    return "IP bloquée par le pare-feu pendant 2 minutes."


def _nft_run(argv):
    result = _run(argv)
    if result.returncode != 0:
        raise HelperError("nftables a refusé la règle.")
    return result


def _ensure_nft_rules(nft):
    family, table = _NFT_TABLE
    existing = _run([nft, "list", "table", family, table])
    if existing.returncode != 0:
        created = False
        try:
            _nft_run([nft, "add", "table", family, table])
            created = True
            _nft_run(
                [
                    nft,
                    "add",
                    "set",
                    family,
                    table,
                    "blocked_v4",
                    "{ type ipv4_addr; flags timeout; }",
                ]
            )
            _nft_run(
                [
                    nft,
                    "add",
                    "set",
                    family,
                    table,
                    "blocked_v6",
                    "{ type ipv6_addr; flags timeout; }",
                ]
            )
            _nft_run(
                [
                    nft,
                    "add",
                    "chain",
                    family,
                    table,
                    "input",
                    "{ type filter hook input priority -1; policy accept; }",
                ]
            )
            _nft_run(
                [
                    nft,
                    "add",
                    "rule",
                    family,
                    table,
                    "input",
                    "ip",
                    "saddr",
                    "@blocked_v4",
                    "tcp",
                    "dport",
                    "22",
                    "drop",
                ]
            )
            _nft_run(
                [
                    nft,
                    "add",
                    "rule",
                    family,
                    table,
                    "input",
                    "ip6",
                    "saddr",
                    "@blocked_v6",
                    "tcp",
                    "dport",
                    "22",
                    "drop",
                ]
            )
        except HelperError:
            if created:
                _run([nft, "delete", "table", family, table])
            raise
        return

    ruleset = existing.stdout.casefold()
    required = (
        "blocked_v4",
        "blocked_v6",
        "hook input",
        "ip saddr @blocked_v4 tcp dport 22 drop",
        "ip6 saddr @blocked_v6 tcp dport 22 drop",
    )
    if not all(token in ruleset for token in required):
        raise HelperError("La table nftables réservée à NODEX est incompatible.")


def _nft_block(address):
    nft = next(
        (
            path
            for path in ("/usr/sbin/nft", "/usr/bin/nft")
            if os.path.isfile(path)
        ),
        None,
    )
    if nft is None:
        raise HelperError("nftables est indisponible.")
    _ensure_nft_rules(nft)
    set_name = "blocked_v4" if address.version == 4 else "blocked_v6"
    family, table = _NFT_TABLE
    element = f"{{ {address} timeout 2m }}"
    _nft_run([nft, "add", "element", family, table, set_name, element])
    return "IP bloquée par nftables pendant 2 minutes."


def _nft_ip_blocked(address):
    nft = next(
        (
            path
            for path in ("/usr/sbin/nft", "/usr/bin/nft")
            if os.path.isfile(path)
        ),
        None,
    )
    if nft is None:
        raise HelperError("nftables est indisponible.")
    family, table = _NFT_TABLE
    full_ruleset = _run([nft, "list", "ruleset"])
    if full_ruleset.returncode != 0:
        raise HelperError("Impossible de lire les règles nftables.")
    address_pattern = re.compile(
        r"(?<![0-9A-Fa-f:.])"
        + re.escape(str(address))
        + r"(?![0-9A-Fa-f:.])"
    )
    direct_rule = re.compile(
        r"\b(?:ip|ip6)\s+saddr\s+"
        + re.escape(str(address))
        + r"\s+tcp\s+dport\s+(?:22|ssh)\s+drop\b"
    )
    if direct_rule.search(full_ruleset.stdout.casefold()):
        return "blocked"
    table_result = _run([nft, "list", "table", family, table])
    if table_result.returncode != 0:
        return "not_blocked"
    ruleset = table_result.stdout.casefold()
    required = (
        "blocked_v4",
        "blocked_v6",
        "hook input",
        "ip saddr @blocked_v4 tcp dport 22 drop",
        "ip6 saddr @blocked_v6 tcp dport 22 drop",
    )
    if not all(token in ruleset for token in required):
        raise HelperError("La table nftables réservée à NODEX est incompatible.")
    set_name = "blocked_v4" if address.version == 4 else "blocked_v6"
    set_result = _run([nft, "list", "set", family, table, set_name])
    if set_result.returncode != 0:
        raise HelperError("Impossible de lire l’ensemble nftables NODEX.")
    return "blocked" if address_pattern.search(set_result.stdout) else "not_blocked"


def _ufw_ip_blocked(address):
    iptables_name = "iptables" if address.version == 4 else "ip6tables"
    iptables = next(
        (
            path
            for path in (
                f"/usr/sbin/{iptables_name}",
                f"/usr/bin/{iptables_name}",
            )
            if os.path.isfile(path)
        ),
        None,
    )
    if iptables is None:
        raise HelperError("iptables est indisponible.")
    rules = _run([iptables, "-w", "-S", "INPUT"])
    if rules.returncode != 0:
        raise HelperError("Impossible de lire les règles iptables.")
    source = str(address)
    for rule in rules.stdout.splitlines():
        parts = rule.split()
        if (
            "-s" in parts
            and parts[parts.index("-s") + 1].split("/", 1)[0] == source
            and "--dport" in parts
            and parts[parts.index("--dport") + 1] == "22"
            and "-j" in parts
            and parts[parts.index("-j") + 1] == "DROP"
        ):
            return "blocked"
    return "not_blocked"


def check_ssh_ip(source_ip):
    address = _validated_ip(source_ip)
    firewall = detect_firewall()
    if firewall == "nftables":
        return _nft_ip_blocked(address) + ":nftables"
    if firewall == "ufw":
        return _ufw_ip_blocked(address) + ":ufw"
    raise HelperError("Aucun pare-feu SSH pris en charge n’est actif.")


def block_ssh_ip(source_ip):
    address = _validated_ip(source_ip)
    firewall = detect_firewall()
    if firewall == "ufw":
        return _ufw_runtime_block(address)
    if firewall == "nftables":
        return _nft_block(address)
    raise HelperError("Aucun pare-feu SSH pris en charge n’est actif.")


def lock_password(username):
    username = _validated_username(username)
    if not is_lockable_password_account(username):
        raise HelperError("Compte introuvable, système ou non pris en charge.")

    status = _run(["/usr/bin/passwd", "-S", username])
    if status.returncode != 0:
        raise HelperError("Impossible de vérifier l’état du mot de passe.")
    fields = status.stdout.split()
    if len(fields) < 2:
        raise HelperError("État du mot de passe illisible.")
    if fields[1] == "L":
        raise HelperError("Le mot de passe est déjà verrouillé.")
    if fields[1] not in ("P", "NP"):
        raise HelperError("État du mot de passe non pris en charge.")

    locked = _run(["/usr/bin/passwd", "-l", username])
    if locked.returncode != 0:
        raise HelperError("Le verrouillage du mot de passe a échoué.")
    return (
        "Mot de passe verrouillé. L’authentification SSH par clé publique "
        "peut encore fonctionner."
    )


def is_lockable_password_account(username):
    if (
        pwd is None
        or not isinstance(username, str)
        or not _USERNAME.fullmatch(username)
    ):
        return False
    try:
        account = pwd.getpwnam(username)
    except KeyError:
        return False
    return account.pw_uid >= 1000 and username not in ("root", "nobody")


def terminate_ssh_session(session_id, username, source_ip):
    username = _validated_username(username)
    address = _validated_ip(source_ip)
    properties = _session_properties(session_id)
    try:
        remote_address = ipaddress.ip_address(properties.get("RemoteHost", ""))
    except ValueError as error:
        raise HelperError(
            "La session ne correspond plus à une IP SSH valide."
        ) from error
    if (
        properties.get("Remote") != "yes"
        or properties.get("Name") != username
        or remote_address != address
    ):
        raise HelperError("La session ne correspond plus à l’alerte.")

    result = _run(["/usr/bin/loginctl", "terminate-session", session_id])
    if result.returncode != 0:
        raise HelperError("La terminaison de la session a échoué.")
    return "Session SSH terminée."


def flush_dns_cache():
    policy = os.environ.get("NODEX_DNS_CACHE_REMEDIATION", "").strip().lower()
    if not policy:
        try:
            policy = open(
                "/etc/nodex/dns_cache_remediation",
                encoding="utf-8",
            ).read().strip().lower()
        except OSError:
            policy = ""
    if policy not in (
        "1",
        "true",
        "yes",
    ):
        raise HelperError("Vidage DNS désactivé par la politique.")
    candidates = (
        "/usr/bin/resolvectl",
        "/usr/sbin/resolvectl",
        "/usr/bin/systemd-resolve",
    )
    for executable in candidates:
        if not os.path.isfile(executable):
            continue
        arguments = (
            [executable, "flush-caches"]
            if executable.endswith("resolvectl")
            else [executable, "--flush-caches"]
        )
        result = _run(arguments, timeout=20)
        if result.returncode == 0:
            return "Cache DNS vidé."
    raise HelperError("Aucun résolveur local disponible ou vidage refusé.")


def reconfigure_interface(interface):
    if not isinstance(interface, str) or not _INTERFACE.fullmatch(interface):
        raise HelperError("Interface invalide.")

    configured = os.environ.get("NODEX_REPAIRABLE_INTERFACES", "")
    if not configured:
        try:
            configured = open(
                "/etc/nodex/repairable_interfaces",
                encoding="utf-8",
            ).read()
        except OSError:
            configured = ""
    repairable = {
        name.strip()
        for name in configured.split(",")
        if name.strip()
    }
    api_interface = os.environ.get("NODEX_API_INTERFACE", "").strip()
    if not api_interface:
        try:
            api_interface = open(
                "/etc/nodex/api_interface",
                encoding="utf-8",
            ).read().strip()
        except OSError:
            api_interface = ""
    if interface not in repairable:
        raise HelperError("Interface absente de la liste autorisée.")
    if interface == api_interface:
        raise HelperError("L’interface portant l’API ne peut pas être reconfigurée.")

    result = _run(["/usr/bin/networkctl", "reconfigure", interface], timeout=30)
    if result.returncode != 0:
        raise HelperError("networkctl a refusé la reconfiguration.")
    return f"Reconfiguration demandée pour {interface}."


def renew_dhcp_interface(interface):
    if not isinstance(interface, str) or not _INTERFACE.fullmatch(interface):
        raise HelperError("Interface invalide.")

    configured = os.environ.get("NODEX_DHCP_RENEW_INTERFACES", "")
    if not configured:
        try:
            configured = open(
                "/etc/nodex/dhcp_renew_interfaces",
                encoding="utf-8",
            ).read()
        except OSError:
            configured = ""
    renewable = {
        name.strip()
        for name in configured.split(",")
        if name.strip()
    }
    api_interface = os.environ.get("NODEX_API_INTERFACE", "").strip()
    if not api_interface:
        try:
            api_interface = open(
                "/etc/nodex/api_interface",
                encoding="utf-8",
            ).read().strip()
        except OSError:
            api_interface = ""
    if interface not in renewable:
        raise HelperError("Interface absente de la politique DHCP autorisée.")
    if interface == api_interface:
        raise HelperError("L’interface portant l’API ne peut pas renouveler son DHCP.")

    if os.path.isfile("/usr/bin/networkctl"):
        result = _run(["/usr/bin/networkctl", "renew", interface], timeout=30)
    elif os.path.isfile("/usr/bin/nmcli"):
        result = _run(["/usr/bin/nmcli", "device", "reapply", interface], timeout=30)
    else:
        raise HelperError("Aucun gestionnaire DHCP pris en charge n’est disponible.")
    if result.returncode != 0:
        raise HelperError("Renouvellement DHCP refusé.")
    return f"Renouvellement DHCP demandé pour {interface}."


def _parser():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="action", required=True)

    subparsers.add_parser("check-helper")
    subparsers.add_parser("detect-firewall")

    find_session = subparsers.add_parser("find-ssh-session")
    find_session.add_argument("--username", required=True)
    find_session.add_argument("--source-ip", required=True)

    terminate = subparsers.add_parser("terminate-session")
    terminate.add_argument("--session-id", required=True)
    terminate.add_argument("--username", required=True)
    terminate.add_argument("--source-ip", required=True)

    block = subparsers.add_parser("block-ssh-ip")
    block.add_argument("--source-ip", required=True)
    check = subparsers.add_parser("check-ssh-ip")
    check.add_argument("--source-ip", required=True)

    lock = subparsers.add_parser("lock-password")
    lock.add_argument("--username", required=True)

    reconfigure = subparsers.add_parser("reconfigure-interface")
    reconfigure.add_argument("--interface", required=True)
    renew_dhcp = subparsers.add_parser("renew-dhcp")
    renew_dhcp.add_argument("--interface", required=True)
    subparsers.add_parser("flush-dns-cache")
    return parser


def _dispatch(arguments):
    if arguments.action == "check-helper":
        return "ready"
    if arguments.action == "detect-firewall":
        firewall = detect_firewall()
        if firewall is None:
            raise HelperError(
                "Aucun UFW actif ou pare-feu nftables disponible."
            )
        return firewall
    if arguments.action == "find-ssh-session":
        session_id = find_ssh_session(
            arguments.username,
            arguments.source_ip,
        )
        if session_id is None:
            raise HelperError(
                "Aucune session SSH active unique ne correspond à cette alerte."
            )
        return session_id
    if arguments.action == "terminate-session":
        return terminate_ssh_session(
            arguments.session_id,
            arguments.username,
            arguments.source_ip,
        )
    if arguments.action == "block-ssh-ip":
        return block_ssh_ip(arguments.source_ip)
    if arguments.action == "check-ssh-ip":
        return check_ssh_ip(arguments.source_ip)
    if arguments.action == "lock-password":
        return lock_password(arguments.username)
    if arguments.action == "reconfigure-interface":
        return reconfigure_interface(arguments.interface)
    if arguments.action == "renew-dhcp":
        return renew_dhcp_interface(arguments.interface)
    if arguments.action == "flush-dns-cache":
        return flush_dns_cache()
    raise HelperError("Action non autorisée.")


def main(argv=None):
    if os.geteuid() != 0:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "result": "Le helper doit être exécuté en root.",
                }
            )
        )
        return 1
    try:
        result = _dispatch(_parser().parse_args(argv))
    except HelperError as error:
        print(json.dumps({"status": "failed", "result": str(error)}))
        return 1
    print(json.dumps({"status": "success", "result": result}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
