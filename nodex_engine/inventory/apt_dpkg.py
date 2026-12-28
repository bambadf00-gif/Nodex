"""Lecture de l'inventaire installé dans la base de données DPKG."""

from nodex_engine.inventory.commands import run_read_only_command


def collect_apt_dpkg_software():
    """Retourne les paquets installés connus de DPKG.

    Returns:
        list[dict]: Paquets avec nom, version, architecture et état.

    Raises:
        FileNotFoundError: Si dpkg-query n'est pas disponible.
        PermissionError: Si la base de paquets est inaccessible.
        RuntimeError: Si dpkg-query termine avec une erreur.
        subprocess.SubprocessError: Si dpkg-query dépasse son délai.
    """
    output = run_read_only_command(
        [
            "dpkg-query",
            "--show",
            (
                "--showformat=${binary:Package}\t${Version}\t"
                "${Architecture}\t${Status}\n"
            ),
        ]
    )
    software = []

    for line in output.splitlines():
        columns = line.split("\t", 3)
        if len(columns) != 4:
            continue

        package_id, version, architecture, status = columns
        if not status.endswith(" installed"):
            continue

        name = package_id.rsplit(":", 1)[0]
        software.append(
            {
                "name": name,
                "version": version or None,
                "manager": "dpkg",
                "publisher": None,
                "package_id": package_id,
                "architecture": architecture or None,
                "status": status,
                "location": None,
            }
        )

    return software
