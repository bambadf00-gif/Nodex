"""Lecture des applications installées avec Flatpak."""

from nodex_engine.inventory.commands import run_read_only_command


def collect_flatpak_software():
    """Retourne les applications Flatpak et leur origine si disponible.

    Returns:
        list[dict]: Applications avec identifiant, version et origine.

    Raises:
        FileNotFoundError: Si la commande flatpak n'est pas disponible.
        PermissionError: Si Flatpak refuse l'accès à sa liste.
        RuntimeError: Si flatpak termine avec une erreur.
        subprocess.SubprocessError: Si flatpak dépasse son délai.
    """
    output = run_read_only_command(
        [
            "flatpak",
            "list",
            "--app",
            "--columns=application,name,version,origin",
        ]
    )
    software = []

    for line in output.splitlines():
        columns = line.split("\t")
        if len(columns) < 2:
            continue

        package_id = columns[0].strip()
        name = columns[1].strip()
        if not package_id or not name:
            continue

        version = columns[2].strip() if len(columns) > 2 else ""
        origin = columns[3].strip() if len(columns) > 3 else ""
        software.append(
            {
                "name": name,
                "version": version or None,
                "manager": "flatpak",
                "publisher": None,
                "package_id": package_id,
                "architecture": None,
                "status": "installed",
                "location": None,
                "origin": origin or None,
            }
        )

    return software
