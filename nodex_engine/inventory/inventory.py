"""Assemblage, fusion et génération de l'inventaire logiciel NODEX."""

from datetime import datetime, timezone
import json
import platform
import subprocess

from nodex_engine.inventory import (
    apt_dpkg,
    flatpak,
    manual,
    node_envs,
    python_envs,
    snap,
)


_SOURCES = (
    ("dpkg", apt_dpkg.collect_apt_dpkg_software),
    ("snap", snap.collect_snap_software),
    ("flatpak", flatpak.collect_flatpak_software),
    ("python", python_envs.collect_python_software),
    ("node", node_envs.collect_node_runtime),
    ("npm", node_envs.collect_npm_software),
    ("manual_paths", manual.collect_manual_software),
)


def deduplicate_software(software_list):
    """Supprime les entrées répétées provenant d'une même source.

    Args:
        software_list: Enregistrements normalisés de plusieurs collecteurs.

    Returns:
        list[dict]: Enregistrements uniques, en conservant leur ordre initial.
    """
    unique_software = []
    seen_packages = set()

    for software in software_list:
        identity = (
            software.get("manager"),
            (
                software.get("package_id") or software.get("name") or ""
            ).casefold(),
            software.get("version"),
            _normalize_location(software.get("location")),
            software.get("architecture"),
        )
        if identity in seen_packages:
            continue
        seen_packages.add(identity)
        unique_software.append(software)

    return unique_software


def _normalize_location(location):
    """Normalise les chemins pour les comparer sans distinction de casse."""
    if location is None:
        return None
    return location.replace("\\", "/").rstrip("/").casefold()


def _collect_source(source_name, collector, sources, errors):
    """Exécute un collecteur et rapporte sa disponibilité et ses erreurs."""
    try:
        software = collector()
    except (
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        ValueError,
    ) as error:
        sources.append(
            {
                "name": source_name,
                "available": False,
                "software_count": 0,
            }
        )
        errors.append(
            {
                "source": source_name,
                "error_type": type(error).__name__,
                "message": str(error),
            }
        )
        return []

    sources.append(
        {
            "name": source_name,
            "available": True,
            "software_count": len(software),
        }
    )
    return software


def collect_software_inventory():
    """Collecte les logiciels détectables et retourne un dictionnaire JSON.

    Returns:
        dict: Horodatage, système, logiciels, comptes par gestionnaire,
        sources interrogées et erreurs de collecte.
    """
    software = []
    sources = []
    errors = []

    for source_name, collector in _SOURCES:
        software.extend(
            _collect_source(source_name, collector, sources, errors)
        )

    software = deduplicate_software(software)
    manager_counts = {}
    for item in software:
        manager = item.get("manager") or "unknown"
        manager_counts[manager] = manager_counts.get(manager, 0) + 1

    system_info = {
        "name": platform.system() or None,
        "release": platform.release() or None,
        "architecture": platform.machine() or None,
    }

    return {
        "timestamp": datetime.now(timezone.utc).isoformat().replace(
            "+00:00", "Z"
        ),
        "system": system_info,
        "inventory": {
            "total": len(software),
            "by_manager": manager_counts,
            "software": software,
        },
        "sources": sources,
        "errors": errors,
    }


def collect_software_inventory_json():
    """Retourne l'inventaire complet sous forme de texte JSON.

    Returns:
        str: JSON indenté et lisible, encodé en Unicode.
    """
    return json.dumps(
        collect_software_inventory(),
        indent=2,
        ensure_ascii=False,
    )
