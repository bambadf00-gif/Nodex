"""Assemble les données du collecteur dans une structure JSON."""

from datetime import datetime, timezone
import subprocess

import psutil

from nodex_engine.collector import (
    disk,
    network,
    processes,
    services,
    system_info,
)


def _collect_section(name, function, errors):
    """Exécute une section et conserve l'erreur si sa collecte échoue.

    Args:
        name: Nom de la section, utilisé dans le rapport d'erreurs.
        function: Fonction qui collecte la section.
        errors: Liste partagée où ajouter les erreurs de collecte.

    Returns:
        dict: Données de la section ou un dictionnaire vide en cas d'erreur
        système connue.
    """
    try:
        return function()
    except (
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        psutil.Error,
    ) as error:
        errors.append({"section": name, "message": str(error)})
        return {}


def collect_system_data():
    """Collecte les informations disponibles sur le système.

    Returns:
        dict: Toutes les sections du collecteur, l'heure UTC et les erreurs
        rencontrées. Le résultat peut être converti en JSON.
    """
    errors = []
    system = _collect_section(
        "system", system_info.collect_system_info, errors
    )
    cpu = _collect_section("cpu", system_info.collect_cpu_info, errors)
    memory = _collect_section(
        "memory", system_info.collect_memory_info, errors
    )

    disk_data = _collect_section(
        "disk", disk.collect_disk_info, errors
    )
    for error in disk_data.pop("errors", []):
        errors.append({"section": "disk", **error})
    disk_data.setdefault("partitions", [])

    network_data = _collect_section(
        "network", network.collect_network_info, errors
    )
    network_data.setdefault("interfaces", [])

    process_data = _collect_section(
        "processes", processes.collect_processes_info, errors
    )
    for error in process_data.pop("errors", []):
        errors.append({"section": "processes", **error})

    services_data = _collect_section(
        "services", services.collect_services_info, errors
    )
    if not services_data:
        services_data = {"available": False, "items": []}

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "system": system,
        "cpu": cpu,
        "memory": memory,
        "disk": disk_data,
        "network": network_data,
        "processes": process_data.get("items", []),
        "services": services_data,
        "errors": errors,
    }
