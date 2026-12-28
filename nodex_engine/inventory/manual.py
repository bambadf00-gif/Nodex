"""Détection limitée de logiciels dans des emplacements manuels connus."""

import os


_SYSTEM_PATHS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin")


def _is_executable_file(path):
    """Indique si un chemin est un fichier exécutable."""
    return os.path.isfile(path) and os.access(path, os.X_OK)


def _manual_software(name, location, status):
    """Crée un enregistrement pour un logiciel dont la source est inconnue."""
    return {
        "name": name,
        "version": None,
        "manager": "manual_or_unknown",
        "publisher": None,
        "package_id": None,
        "architecture": None,
        "status": status,
        "location": location,
    }


def collect_manual_software(
    opt_directory="/opt",
    local_bin_directory="/usr/local/bin",
    path_value=None,
):
    """Repère des entrées immédiates dans des emplacements connus.

    Le collecteur ne lance jamais les binaires trouvés pour deviner leur
    version. Les informations inconnues restent donc à None.

    Args:
        opt_directory: Répertoire /opt à examiner sans récursion.
        local_bin_directory: Répertoire local de binaires à examiner.
        path_value: PATH facultatif, utile notamment pour les tests.

    Returns:
        list[dict]: Entrées candidates avec nom, état et emplacement.

    Raises:
        OSError: Si un emplacement ne peut pas être consulté.
    """
    if path_value is None:
        path_value = os.environ.get("PATH", "")

    software = []
    seen_locations = set()
    known_directories = [
        os.path.abspath(opt_directory),
        os.path.abspath(local_bin_directory),
    ]

    for directory in known_directories:
        if not os.path.isdir(directory):
            continue

        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    status = "directory_detected"
                elif _is_executable_file(entry.path):
                    status = "executable_detected"
                else:
                    continue

                location = os.path.realpath(entry.path)
                normalized_location = os.path.normcase(location)
                if normalized_location in seen_locations:
                    continue
                seen_locations.add(normalized_location)
                software.append(_manual_software(entry.name, location, status))

    local_bin = os.path.normcase(os.path.realpath(local_bin_directory))
    system_paths = {
        os.path.normcase(os.path.realpath(directory))
        for directory in _SYSTEM_PATHS
    }

    for directory in path_value.split(os.pathsep):
        if not directory or not os.path.isdir(directory):
            continue

        real_directory = os.path.normcase(os.path.realpath(directory))
        if real_directory == local_bin or real_directory in system_paths:
            continue

        with os.scandir(directory) as entries:
            for entry in entries:
                if not _is_executable_file(entry.path):
                    continue

                location = os.path.realpath(entry.path)
                normalized_location = os.path.normcase(location)
                if normalized_location in seen_locations:
                    continue
                seen_locations.add(normalized_location)
                software.append(
                    _manual_software(
                        entry.name,
                        location,
                        "executable_detected",
                    )
                )

    return software
