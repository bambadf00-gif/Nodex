"""Liste les services systemd sans modifier leur état."""

import subprocess


def collect_services_info():
    """Retourne les services connus de systemd et leur état.

    Returns:
        dict: Indique si systemd a répondu et contient les services listés.

    Raises:
        OSError: Si la commande systemctl est absente ou inaccessible.
        subprocess.SubprocessError: Si systemctl dépasse le délai autorisé.
        RuntimeError: Si systemctl termine avec une erreur.
    """
    result = subprocess.run(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.strip() or "systemctl a retourné une erreur."
        raise RuntimeError(message)

    services = []
    for line in result.stdout.splitlines():
        columns = line.split(None, 4)
        if len(columns) < 4:
            continue

        services.append(
            {
                "name": columns[0],
                "load_state": columns[1],
                "active_state": columns[2],
                "sub_state": columns[3],
                "description": columns[4] if len(columns) == 5 else "",
            }
        )

    return {"available": True, "items": services}
