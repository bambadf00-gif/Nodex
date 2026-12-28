"""Lecture des paquets Python dans les interpréteurs accessibles par PATH."""

import json
import os
import re

from nodex_engine.inventory.commands import run_read_only_command


_PYTHON_NAME = re.compile(r"^python(?:3(?:\.\d+)?)?(?:\.exe)?$", re.IGNORECASE)


def _find_python_executables(path_value=None):
    """Trouve les exécutables Python nommés dans les dossiers du PATH.

    Args:
        path_value: Valeur PATH à examiner, ou PATH actuel si elle est None.

    Returns:
        list[str]: Chemins uniques vers les exécutables Python accessibles.

    Raises:
        OSError: Si un dossier PATH ne peut pas être consulté.
    """
    if path_value is None:
        path_value = os.environ.get("PATH", "")

    executables = []
    seen_paths = set()
    for directory in path_value.split(os.pathsep):
        if not directory:
            continue

        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if not _PYTHON_NAME.match(entry.name):
                        continue
                    if not entry.is_file() or not os.access(
                        entry.path,
                        os.X_OK,
                    ):
                        continue

                    real_path = os.path.realpath(entry.path)
                    normalized_path = os.path.normcase(real_path)
                    if normalized_path not in seen_paths:
                        seen_paths.add(normalized_path)
                        executables.append(real_path)
        except FileNotFoundError:
            # PATH peut contenir un dossier supprimé depuis sa configuration.
            continue

    return executables


def _environment_location(executable):
    """Retourne un emplacement utile pour décrire l'environnement Python."""
    executable_directory = os.path.dirname(executable)
    if os.path.basename(executable_directory).lower() in ("bin", "scripts"):
        return os.path.dirname(executable_directory)
    return executable_directory


def collect_python_software(path_value=None):
    """Retourne les paquets des interpréteurs Python trouvés dans le PATH.

    Args:
        path_value: PATH facultatif, utile notamment pour les tests.

    Returns:
        list[dict]: Paquets pip et le chemin de leur environnement Python.

    Raises:
        FileNotFoundError: Si aucun interpréteur Python accessible
        n'est trouvé.
        OSError: Si un dossier du PATH ne peut pas être consulté.
        ValueError: Si pip ne retourne pas un document JSON valide.
        RuntimeError: Si pip retourne une erreur.
        subprocess.SubprocessError: Si un interpréteur dépasse son délai.
    """
    executables = _find_python_executables(path_value)
    if not executables:
        raise FileNotFoundError(
            "Aucun interpréteur Python trouvé dans le PATH."
        )

    software = []
    for executable in executables:
        output = run_read_only_command(
            [
                executable,
                "-m",
                "pip",
                "list",
                "--format=json",
            ]
        )
        packages = json.loads(output)
        environment = _environment_location(executable)

        for package in packages:
            name = package.get("name")
            if not name:
                continue
            software.append(
                {
                    "name": name,
                    "version": package.get("version") or None,
                    "manager": "pip",
                    "publisher": None,
                    "package_id": name,
                    "architecture": None,
                    "status": "installed",
                    "location": environment,
                    "python_executable": executable,
                }
            )

    return software
