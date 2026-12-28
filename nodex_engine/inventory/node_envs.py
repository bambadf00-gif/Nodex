"""Lecture de Node.js, npm et des paquets npm globaux."""

import json
import os
import shutil
import subprocess

from nodex_engine.inventory.commands import run_read_only_command


def collect_node_runtime():
    """Retourne les informations sur l'exécutable Node.js accessible.

    Returns:
        list[dict]: Version et chemin de l'exécutable Node.js.

    Raises:
        FileNotFoundError: Si la commande node n'est pas accessible.
        RuntimeError: Si Node.js retourne une erreur.
        subprocess.SubprocessError: Si la commande dépasse son délai.
    """
    node_path = shutil.which("node")
    if not node_path:
        raise FileNotFoundError("La commande node n'est pas disponible.")

    node_path = os.path.realpath(node_path)
    node_version = run_read_only_command([node_path, "--version"]).strip()
    return [
        {
            "name": "Node.js",
            "version": node_version or None,
            "manager": "path",
            "publisher": None,
            "package_id": "node",
            "architecture": None,
            "status": "available",
            "location": node_path,
        }
    ]


def collect_npm_software():
    """Retourne npm et ses paquets globaux lorsqu'ils sont accessibles.

    Returns:
        list[dict]: Version de npm et les paquets globaux inventoriés.

    Raises:
        FileNotFoundError: Si la commande npm n'est pas accessible.
        ValueError: Si npm ne retourne pas un document JSON valide.
        RuntimeError: Si npm retourne une erreur.
        subprocess.SubprocessError: Si une commande dépasse son délai.
    """
    npm_path = shutil.which("npm")
    if not npm_path:
        raise FileNotFoundError("La commande npm n'est pas disponible.")

    npm_path = os.path.realpath(npm_path)
    npm_version = run_read_only_command([npm_path, "--version"]).strip()
    package_root = run_read_only_command(
        [npm_path, "root", "--global"]
    ).strip()
    output = run_read_only_command(
        [npm_path, "list", "--global", "--depth=0", "--json"]
    )
    npm_data = json.loads(output)

    software = [
        {
            "name": "npm",
            "version": npm_version or None,
            "manager": "path",
            "publisher": None,
            "package_id": "npm",
            "architecture": None,
            "status": "available",
            "location": npm_path,
        }
    ]
    for name, package in npm_data.get("dependencies", {}).items():
        software.append(
            {
                "name": name,
                "version": package.get("version"),
                "manager": "npm",
                "publisher": None,
                "package_id": name,
                "architecture": None,
                "status": "installed",
                "location": package_root or None,
            }
        )

    return software
