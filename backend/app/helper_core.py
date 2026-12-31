"""Shared root-helper validation and command execution."""

import ipaddress
import re
import subprocess


SESSION_ID = re.compile(r"^[0-9]{1,12}$")
USERNAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$")
NFT_TABLE = ("inet", "nodex_agent")
INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


class HelperError(RuntimeError):
    """Raised when a fixed action cannot be safely completed."""


def run(argv, timeout=15):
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


def validated_ip(value):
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


def validated_username(value):
    if (
        not isinstance(value, str)
        or not USERNAME.fullmatch(value)
        or value in ("root", "nobody")
    ):
        raise HelperError("Compte invalide ou protégé.")
    return value


def session_properties(session_id, run_func=run):
    if not isinstance(session_id, str) or not SESSION_ID.fullmatch(session_id):
        raise HelperError("Identifiant de session invalide.")
    result = run_func(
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
