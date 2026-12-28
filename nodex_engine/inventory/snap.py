"""Lecture des applications installées avec Snap."""

from nodex_engine.inventory.commands import run_read_only_command


def collect_snap_software():
    """Retourne les snaps installés, y compris leur éditeur quand il existe.

    Returns:
        list[dict]: Applications Snap avec nom, version, éditeur et état.

    Raises:
        FileNotFoundError: Si la commande snap n'est pas disponible.
        PermissionError: Si snap refuse l'accès à sa liste.
        RuntimeError: Si snap termine avec une erreur.
        subprocess.SubprocessError: Si snap dépasse son délai.
    """
    output = run_read_only_command(["snap", "list"])
    software = []

    for line in output.splitlines():
        columns = line.split(None, 5)
        if len(columns) < 2 or columns[0].lower() == "name":
            continue

        name, version = columns[:2]
        publisher = columns[4] if len(columns) > 4 else None
        software.append(
            {
                "name": name,
                "version": version or None,
                "manager": "snap",
                "publisher": publisher or None,
                "package_id": name,
                "architecture": None,
                "status": "installed",
                "location": None,
            }
        )

    return software
