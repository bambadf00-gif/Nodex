"""Orchestration des collecteurs et génération du rapport Data Engine."""

import json
import subprocess

from nodex_engine.collector import collect_system_data
from nodex_engine.inventory import collect_software_inventory
from nodex_engine.processing.events import (
    create_change_events,
    create_error_events,
    create_service_events,
)
from nodex_engine.processing.inventory_changes import (
    compare_software_inventories,
)
from nodex_engine.processing.normalization import (
    normalize_error,
    normalize_timestamp,
)
from nodex_engine.processing.thresholds import evaluate_thresholds


_COLLECTION_EXCEPTIONS = (
    OSError,
    RuntimeError,
    subprocess.SubprocessError,
    ValueError,
)


def _collect_modules(errors):
    """Appelle les deux phases et conserve séparément leurs échecs."""
    try:
        system_data = collect_system_data()
        if not isinstance(system_data, dict):
            errors.append(
                normalize_error(
                    TypeError(
                        "Le collecteur système n'a pas retourné un objet."
                    ),
                    "system_collector",
                )
            )
            system_data = None
    except _COLLECTION_EXCEPTIONS as error:
        errors.append(normalize_error(error, "system_collector"))
        system_data = None

    try:
        inventory_data = collect_software_inventory()
        if not isinstance(inventory_data, dict):
            errors.append(
                normalize_error(
                    TypeError(
                        "L'inventaire logiciel n'a pas retourné un objet."
                    ),
                    "software_inventory",
                )
            )
            inventory_data = None
    except _COLLECTION_EXCEPTIONS as error:
        errors.append(normalize_error(error, "software_inventory"))
        inventory_data = None

    if isinstance(system_data, dict):
        errors.extend(
            normalize_error(error, "system_collector")
            for error in system_data.get("errors", [])
        )

    if isinstance(inventory_data, dict):
        errors.extend(
            normalize_error(error, "software_inventory")
            for error in inventory_data.get("errors", [])
        )

    return system_data, inventory_data


def _source_status(data, errors, source_name):
    """Retourne le statut disponible, partiel ou indisponible d'une source."""
    if data is None:
        status = "unavailable"
    elif any(error["source"].startswith(source_name) for error in errors):
        status = "partial"
    else:
        status = "available"
    return {"status": status}


def _metric_data(system_data):
    """Sépare les métriques du système et des erreurs du collecteur."""
    if not isinstance(system_data, dict):
        return None
    return {
        name: value
        for name, value in system_data.items()
        if name not in ("system", "collected_at", "errors")
    }


def collect_data_report(previous_inventory=None, thresholds=None):
    """Centralise les phases 1 et 2 et produit le rapport NODEX.

    Args:
        previous_inventory: Inventaire précédent facultatif à comparer.
        thresholds: Seuils CPU/RAM/disque facultatifs, en pourcentage.

    Returns:
        dict: Rapport avec système, métriques, logiciels, événements,
        changements, erreurs normalisées, sources et résumé.

    """
    errors = []
    system_data, inventory_data = _collect_modules(errors)
    metrics = _metric_data(system_data)
    system_info = (
        system_data.get("system")
        if isinstance(system_data, dict)
        else None
    )
    software_inventory = (
        inventory_data.get("inventory")
        if isinstance(inventory_data, dict)
        else None
    )

    changes = []
    if previous_inventory is not None and software_inventory is not None:
        try:
            changes = compare_software_inventories(
                previous_inventory,
                software_inventory,
            )
        except ValueError as error:
            errors.append(normalize_error(error, "inventory_comparison"))

    timestamp = normalize_timestamp()
    events = []

    try:
        events.extend(evaluate_thresholds(metrics, thresholds, timestamp))
    except ValueError as error:
        errors.append(normalize_error(error, "thresholds"))

    if isinstance(metrics, dict):
        events.extend(
            create_service_events(metrics.get("services"), timestamp)
        )

    events.extend(create_change_events(changes, timestamp))
    events.extend(create_error_events(errors, timestamp))

    inventory_sources = (
        inventory_data.get("sources", [])
        if isinstance(inventory_data, dict)
        else []
    )
    sources = {
        "system_collector": _source_status(
            system_data,
            errors,
            "system_collector",
        ),
        "software_inventory": _source_status(
            inventory_data,
            errors,
            "software_inventory",
        ),
        "software_inventory_details": inventory_sources,
    }

    summary = {
        "total_events": len(events),
        "total_software": (
            len(software_inventory.get("software", []))
            if isinstance(software_inventory, dict)
            and isinstance(software_inventory.get("software"), list)
            else None
        ),
        "total_changes": len(changes),
        "collection_complete": all(
            source["status"] == "available"
            for name, source in sources.items()
            if name != "software_inventory_details"
        ),
        "processing_complete": not errors,
    }

    return {
        "timestamp": timestamp,
        "system": system_info,
        "metrics": metrics,
        "software_inventory": software_inventory,
        "events": events,
        "changes": changes,
        "errors": errors,
        "sources": sources,
        "summary": summary,
    }


def collect_data_report_json(previous_inventory=None, thresholds=None):
    """Retourne le rapport centralisé sous forme de texte JSON.

    Args:
        previous_inventory: Inventaire précédent facultatif.
        thresholds: Seuils CPU/RAM/disque facultatifs.

    Returns:
        str: Rapport JSON indenté et lisible.
    """
    return json.dumps(
        collect_data_report(previous_inventory, thresholds),
        indent=2,
        ensure_ascii=False,
    )
