"""Règles configurables de seuils pour les métriques du serveur."""

import math
from numbers import Real

from nodex_engine.processing.events import create_event


DEFAULT_THRESHOLDS = {
    "cpu_percent": 80.0,
    "memory_percent": 85.0,
    "disk_percent": 90.0,
}


def _validated_thresholds(thresholds):
    """Fusionne et valide les seuils par défaut et ceux fournis."""
    values = dict(DEFAULT_THRESHOLDS)
    if thresholds is None:
        return values
    if not isinstance(thresholds, dict):
        raise ValueError(
            "Les seuils doivent être fournis dans un dictionnaire."
        )

    unknown_names = set(thresholds) - set(DEFAULT_THRESHOLDS)
    if unknown_names:
        raise ValueError(
            "Seuil inconnu : {}.".format(", ".join(sorted(unknown_names)))
        )

    for name, value in thresholds.items():
        if isinstance(value, bool) or not isinstance(value, Real):
            raise ValueError(
                "Le seuil {} doit être un nombre entre 0 et 100.".format(name)
            )
        try:
            numeric_value = float(value)
        except (OverflowError, ValueError) as error:
            raise ValueError(
                "Le seuil {} doit être un nombre entre 0 et 100.".format(name)
            ) from error
        if not math.isfinite(numeric_value) or not 0 <= numeric_value <= 100:
            raise ValueError(
                "Le seuil {} doit être un nombre entre 0 et 100.".format(name)
            )
        values[name] = numeric_value

    return values


def evaluate_thresholds(metrics, thresholds=None, timestamp=None):
    """Détecte les métriques dépassant les seuils configurés.

    Args:
        metrics: Métriques système provenant du collecteur NODEX.
        thresholds: Valeurs optionnelles pour CPU, mémoire et disque.
        timestamp: Heure ISO 8601 commune aux événements.

    Returns:
        list[dict]: Événements créés pour chaque seuil dépassé.

    Raises:
        ValueError: Si un seuil fourni est inconnu ou invalide.
    """
    limits = _validated_thresholds(thresholds)
    events = []
    if not isinstance(metrics, dict):
        return events

    cpu_usage = _numeric_value(metrics.get("cpu"), "usage_percent")
    if cpu_usage is not None and cpu_usage >= limits["cpu_percent"]:
        events.append(
            create_event(
                "cpu_high",
                "cpu",
                "warning",
                "L'utilisation CPU dépasse le seuil configuré.",
                {
                    "usage_percent": cpu_usage,
                    "threshold_percent": limits["cpu_percent"],
                },
                timestamp,
            )
        )

    memory_usage = _numeric_value(metrics.get("memory"), "usage_percent")
    if memory_usage is not None and memory_usage >= limits["memory_percent"]:
        events.append(
            create_event(
                "memory_high",
                "memory",
                "warning",
                "L'utilisation de la mémoire dépasse le seuil configuré.",
                {
                    "usage_percent": memory_usage,
                    "threshold_percent": limits["memory_percent"],
                },
                timestamp,
            )
        )

    disk_data = metrics.get("disk")
    if not isinstance(disk_data, dict):
        return events

    for partition in disk_data.get("partitions", []):
        disk_usage = _numeric_value(partition, "usage_percent")
        if disk_usage is None or disk_usage < limits["disk_percent"]:
            continue

        mountpoint = partition.get("mountpoint")
        events.append(
            create_event(
                "disk_almost_full",
                "disk",
                "warning",
                "L'espace utilisé sur le disque dépasse le seuil configuré.",
                {
                    "mountpoint": mountpoint,
                    "usage_percent": disk_usage,
                    "threshold_percent": limits["disk_percent"],
                },
                timestamp,
            )
        )

    return events


def _numeric_value(section, field):
    """Retourne une mesure numérique finie ou None si elle est indisponible."""
    if not isinstance(section, dict):
        return None

    value = section.get(field)
    if isinstance(value, bool) or not isinstance(value, Real):
        return None
    try:
        numeric_value = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(numeric_value):
        return None
    return numeric_value
