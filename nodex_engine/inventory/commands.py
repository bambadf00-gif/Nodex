"""Fonctions partagées pour interroger les outils système sans les modifier."""

import subprocess


def run_read_only_command(arguments, timeout=30):
    """Exécute une commande de consultation et retourne sa sortie standard.

    Args:
        arguments: Nom de la commande et arguments, sans interprétation shell.
        timeout: Durée maximale d'exécution en secondes.

    Returns:
        str: Texte écrit sur la sortie standard.

    Raises:
        FileNotFoundError: Si la commande n'est pas installée ou accessible.
        PermissionError: Si l'utilisateur ne peut pas lancer la commande.
        subprocess.SubprocessError: Si la commande dépasse le délai autorisé.
        RuntimeError: Si la commande termine avec un code d'erreur.
    """
    result = subprocess.run(
        arguments,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )
    if result.returncode != 0:
        message = result.stderr.strip() or "La commande a retourné une erreur."
        raise RuntimeError(message)

    return result.stdout
