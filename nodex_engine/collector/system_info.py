"""Collecte les informations générales, le processeur et la mémoire."""

import os
import platform
import time
from pathlib import Path

import psutil


def _read_linux_distribution():
    """Lit le nom et la version de la distribution Linux.

    Returns:
        tuple[str, str]: Le nom de la distribution et sa version.

    Raises:
        OSError: Si le fichier de version existe mais ne peut pas être lu.
    """
    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return platform.system(), platform.release()

    values = {}
    for line in os_release.read_text(encoding="utf-8").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"')

    name = values.get("PRETTY_NAME") or values.get("NAME")
    version = values.get("VERSION_ID") or platform.release()
    return name or platform.system(), version


def collect_system_info():
    """Retourne les informations générales sur la machine.

    Returns:
        dict: Le nom, le système, la version, l'architecture et le temps de
        fonctionnement en secondes.

    Raises:
        OSError: Si les informations de version Linux ne peuvent pas être lues.
        psutil.Error: Si psutil ne peut pas fournir l'heure de démarrage.
    """
    system_name, system_version = _read_linux_distribution()
    uptime_seconds = max(0, int(time.time() - psutil.boot_time()))
    return {
        "hostname": platform.node(),
        "operating_system": system_name,
        "version": system_version,
        "architecture": platform.machine(),
        "uptime_seconds": uptime_seconds,
    }


def collect_cpu_info():
    """Retourne l'utilisation et le nombre de cœurs du processeur.

    Returns:
        dict: L'utilisation en pourcentage, le nombre de cœurs logiques et la
        charge système (ou None si elle n'est pas prise en charge).

    Raises:
        OSError: Si la lecture de la charge système échoue.
        psutil.Error: Si psutil ne peut pas lire les statistiques CPU.
    """
    load_average = None
    if hasattr(os, "getloadavg"):
        load_average = list(os.getloadavg())

    return {
        "usage_percent": psutil.cpu_percent(interval=0.1),
        "logical_cores": psutil.cpu_count(logical=True),
        "load_average": load_average,
    }


def collect_memory_info():
    """Retourne les capacités et l'utilisation de la mémoire.

    Returns:
        dict: Les capacités totale, utilisée et disponible en octets, ainsi que
        le pourcentage d'utilisation.

    Raises:
        psutil.Error: Si psutil ne peut pas lire les statistiques mémoire.
    """
    memory = psutil.virtual_memory()
    return {
        "total_bytes": memory.total,
        "used_bytes": memory.used,
        "available_bytes": memory.available,
        "usage_percent": memory.percent,
    }
