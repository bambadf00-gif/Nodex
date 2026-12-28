"""Collecte une vue simple des processus en cours."""

import psutil


def collect_processes_info():
    """Retourne les PID, noms et utilisations CPU/mémoire des processus.

    Returns:
        dict: Les processus lus et les erreurs d'accès aux processus.

    Raises:
        psutil.Error: Si l'inventaire général des processus échoue.
    """
    processes = []
    errors = []

    for process in psutil.process_iter(["pid", "name", "memory_percent"]):
        try:
            process_info = process.info
            processes.append(
                {
                    "pid": process_info["pid"],
                    "name": process_info["name"],
                    "cpu_percent": process.cpu_percent(interval=None),
                    "memory_percent": process_info["memory_percent"],
                }
            )
        except psutil.NoSuchProcess:
            # Un processus peut se terminer pendant l'inventaire.
            continue
        except psutil.AccessDenied as error:
            errors.append(
                {
                    "pid": process.pid,
                    "message": str(error),
                }
            )

    return {"items": processes, "errors": errors}
