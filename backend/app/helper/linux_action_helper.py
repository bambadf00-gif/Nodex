#!/usr/bin/python3
"""Compatibility facade for the root-side allowlisted NODEX helper."""

import argparse
import json
import os
import sys

try:
    from .helper_core import (
        HelperError,
        run,
        validated_ip,
        validated_username,
        session_properties,
    )
    from . import helper_firewall as firewall
    from . import helper_actions as actions
except ImportError:
    from helper_core import (
        HelperError,
        run,
        validated_ip,
        validated_username,
        session_properties,
    )
    import helper_firewall as firewall
    import helper_actions as actions


_run = run
pwd = actions.pwd
_validated_ip = validated_ip
_validated_username = validated_username
_session_properties = session_properties


def detect_firewall():
    return firewall.detect_firewall(_run)


def _ufw_runtime_block(address):
    return firewall.ufw_runtime_block(address, _run)


def _nft_run(argv):
    return firewall.nft_run(argv, _run)


def _ensure_nft_rules(nft):
    return firewall.ensure_nft_rules(nft, _run)


def _nft_block(address):
    return firewall.nft_block(
        address,
        _run,
        lambda nft, _run_func: _ensure_nft_rules(nft),
    )


def _nft_ip_blocked(address):
    return firewall.nft_ip_blocked(address, _run)


def _ufw_ip_blocked(address):
    return firewall.ufw_ip_blocked(address, _run)


def check_ssh_ip(source_ip):
    return firewall.check_ssh_ip(source_ip, _run)


def block_ssh_ip(source_ip):
    return firewall.block_ssh_ip(source_ip, _run)


def find_ssh_session(username, source_ip):
    return actions.find_ssh_session(username, source_ip, _run)


def terminate_ssh_session(session_id, username, source_ip):
    return actions.terminate_ssh_session(
        session_id,
        username,
        source_ip,
        _run,
        lambda sid, _run_func: _session_properties(sid),
    )


def lock_password(username):
    actions.pwd = pwd
    return actions.lock_password(username, _run)


def is_lockable_password_account(username):
    actions.pwd = pwd
    return actions.is_lockable_password_account(username)


def flush_dns_cache():
    return actions.flush_dns_cache(_run)


def reconfigure_interface(interface):
    return actions.reconfigure_interface(interface, _run)


def renew_dhcp_interface(interface):
    return actions.renew_dhcp_interface(interface, _run)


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
    renew = subparsers.add_parser("renew-dhcp")
    renew.add_argument("--interface", required=True)
    subparsers.add_parser("flush-dns-cache")
    return parser


def _dispatch(arguments):
    if arguments.action == "check-helper":
        return "ready"
    if arguments.action == "detect-firewall":
        firewall_name = detect_firewall()
        if firewall_name is None:
            raise HelperError("Aucun UFW actif ou pare-feu nftables disponible.")
        return firewall_name
    if arguments.action == "find-ssh-session":
        session_id = find_ssh_session(arguments.username, arguments.source_ip)
        if session_id is None:
            raise HelperError("Aucune session SSH active unique ne correspond à cette alerte.")
        return session_id
    if arguments.action == "terminate-session":
        return terminate_ssh_session(arguments.session_id, arguments.username, arguments.source_ip)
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
        print(json.dumps({"status": "failed", "result": "Le helper doit être exécuté en root."}))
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
