"""UFW/nftables SSH blocking and verification."""

import ipaddress
import os
import re
import secrets

try:
    from .helper_core import HelperError, NFT_TABLE, run, validated_ip
except ImportError:
    from helper_core import HelperError, NFT_TABLE, run, validated_ip


def detect_firewall(run_func=run):
    for path in ("/usr/sbin/nft", "/usr/bin/nft"):
        if not os.path.isfile(path):
            continue
        result = run_func([path, "list", "ruleset"])
        if result.returncode == 0:
            return "nftables"
    for path in ("/usr/sbin/ufw", "/usr/bin/ufw"):
        if not os.path.isfile(path):
            continue
        result = run_func([path, "status"])
        if result.returncode == 0 and "status: active" in result.stdout.casefold():
            return "ufw"
    return None


def ufw_runtime_block(address, run_func=run):
    ufw = next((p for p in ("/usr/sbin/ufw", "/usr/bin/ufw") if os.path.isfile(p)), None)
    iptables_name = "iptables" if address.version == 4 else "ip6tables"
    iptables = next(
        (p for p in (f"/usr/sbin/{iptables_name}", f"/usr/bin/{iptables_name}") if os.path.isfile(p)),
        None,
    )
    systemd_run = next(
        (p for p in ("/usr/bin/systemd-run", "/bin/systemd-run") if os.path.isfile(p)),
        None,
    )
    if ufw is None or iptables is None or systemd_run is None:
        raise HelperError("UFW, iptables ou systemd-run est indisponible.")
    status = run_func([ufw, "status"])
    if status.returncode != 0 or "status: active" not in status.stdout.casefold():
        raise HelperError("UFW n’est pas actif.")
    comment = "nodex-ssh-" + secrets.token_hex(8)
    rule = ["-s", str(address), "-p", "tcp", "--dport", "22", "-m", "comment", "--comment", comment, "-j", "DROP"]
    added = run_func([iptables, "-w", "-I", "INPUT", "1", *rule])
    if added.returncode != 0:
        raise HelperError("Le pare-feu a refusé la règle temporaire.")
    timer = run_func([
        systemd_run, "--quiet", "--collect",
        "--unit=nodex-ssh-unblock-" + secrets.token_hex(8),
        "--on-active=120s", iptables, "-w", "-D", "INPUT", *rule,
    ])
    if timer.returncode != 0:
        try:
            rollback = run_func([iptables, "-w", "-D", "INPUT", *rule])
        except HelperError as error:
            raise HelperError("Expiration impossible et règle non retirée; intervention administrateur nécessaire.") from error
        if rollback.returncode != 0:
            raise HelperError("Expiration impossible et règle non retirée; intervention administrateur nécessaire.")
        raise HelperError("Impossible de programmer la fin du blocage.")
    return "IP bloquée par le pare-feu pendant 2 minutes."


def nft_run(argv, run_func=run):
    result = run_func(argv)
    if result.returncode != 0:
        raise HelperError("nftables a refusé la règle.")
    return result


def ensure_nft_rules(nft, run_func=run):
    family, table = NFT_TABLE
    existing = run_func([nft, "list", "table", family, table])
    if existing.returncode != 0:
        created = False
        try:
            nft_run([nft, "add", "table", family, table], run_func)
            created = True
            nft_run([nft, "add", "set", family, table, "blocked_v4", "{ type ipv4_addr; flags timeout; }"], run_func)
            nft_run([nft, "add", "set", family, table, "blocked_v6", "{ type ipv6_addr; flags timeout; }"], run_func)
            nft_run([nft, "add", "chain", family, table, "input", "{ type filter hook input priority -1; policy accept; }"], run_func)
            nft_run([nft, "add", "rule", family, table, "input", "ip", "saddr", "@blocked_v4", "tcp", "dport", "22", "drop"], run_func)
            nft_run([nft, "add", "rule", family, table, "input", "ip6", "saddr", "@blocked_v6", "tcp", "dport", "22", "drop"], run_func)
        except HelperError:
            if created:
                run_func([nft, "delete", "table", family, table])
            raise
        return
    ruleset = existing.stdout.casefold()
    required = ("blocked_v4", "blocked_v6", "hook input", "ip saddr @blocked_v4 tcp dport 22 drop", "ip6 saddr @blocked_v6 tcp dport 22 drop")
    if not all(token in ruleset for token in required):
        raise HelperError("La table nftables réservée à NODEX est incompatible.")


def nft_block(address, run_func=run, ensure_func=ensure_nft_rules):
    nft = next((p for p in ("/usr/sbin/nft", "/usr/bin/nft") if os.path.isfile(p)), None)
    if nft is None:
        raise HelperError("nftables est indisponible.")
    ensure_func(nft, run_func)
    set_name = "blocked_v4" if address.version == 4 else "blocked_v6"
    family, table = NFT_TABLE
    nft_run([nft, "add", "element", family, table, set_name, f"{{ {address} timeout 2m }}"], run_func)
    return "IP bloquée par nftables pendant 2 minutes."


def nft_ip_blocked(address, run_func=run):
    nft = next((p for p in ("/usr/sbin/nft", "/usr/bin/nft") if os.path.isfile(p)), None)
    if nft is None:
        raise HelperError("nftables est indisponible.")
    family, table = NFT_TABLE
    full = run_func([nft, "list", "ruleset"])
    if full.returncode != 0:
        raise HelperError("Impossible de lire les règles nftables.")
    pattern = re.compile(r"(?<![0-9A-Fa-f:.])" + re.escape(str(address)) + r"(?![0-9A-Fa-f:.])")
    direct = re.compile(r"\b(?:ip|ip6)\s+saddr\s+" + re.escape(str(address)) + r"\s+tcp\s+dport\s+(?:22|ssh)\s+drop\b")
    if direct.search(full.stdout.casefold()):
        return "blocked"
    table_result = run_func([nft, "list", "table", family, table])
    if table_result.returncode != 0:
        return "not_blocked"
    set_name = "blocked_v4" if address.version == 4 else "blocked_v6"
    set_result = run_func([nft, "list", "set", family, table, set_name])
    if set_result.returncode != 0:
        raise HelperError("Impossible de lire l’ensemble nftables NODEX.")
    return "blocked" if pattern.search(set_result.stdout) else "not_blocked"


def ufw_ip_blocked(address, run_func=run):
    iptables_name = "iptables" if address.version == 4 else "ip6tables"
    iptables = next((p for p in (f"/usr/sbin/{iptables_name}", f"/usr/bin/{iptables_name}") if os.path.isfile(p)), None)
    if iptables is None:
        raise HelperError("iptables est indisponible.")
    rules = run_func([iptables, "-w", "-S", "INPUT"])
    if rules.returncode != 0:
        raise HelperError("Impossible de lire les règles iptables.")
    source = str(address)
    for rule in rules.stdout.splitlines():
        parts = rule.split()
        if "-s" in parts and parts[parts.index("-s") + 1].split("/", 1)[0] == source and "--dport" in parts and parts[parts.index("--dport") + 1] == "22" and "-j" in parts and parts[parts.index("-j") + 1] == "DROP":
            return "blocked"
    return "not_blocked"


def check_ssh_ip(source_ip, run_func=run):
    address = validated_ip(source_ip)
    firewall = detect_firewall(run_func)
    if firewall == "nftables":
        return nft_ip_blocked(address, run_func) + ":nftables"
    if firewall == "ufw":
        return ufw_ip_blocked(address, run_func) + ":ufw"
    raise HelperError("Aucun pare-feu SSH pris en charge n’est actif.")


def block_ssh_ip(source_ip, run_func=run):
    address = validated_ip(source_ip)
    firewall = detect_firewall(run_func)
    if firewall == "ufw":
        return ufw_runtime_block(address, run_func)
    if firewall == "nftables":
        return nft_block(address, run_func)
    raise HelperError("Aucun pare-feu SSH pris en charge n’est actif.")
