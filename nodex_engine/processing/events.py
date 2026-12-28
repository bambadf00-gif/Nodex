"""Création d'événements simples pour les rapports NODEX."""

import uuid

from nodex_engine.processing.normalization import normalize_timestamp


def create_event(
    event_type,
    source,
    severity,
    description,
    data=None,
    timestamp=None,
):
    """Construit un événement daté et doté d'un identifiant unique.

    Args:
        event_type: Catégorie d'événement, par exemple cpu_high.
        source: Module ou métrique ayant déclenché l'événement.
        severity: Niveau informatif, warning ou critical.
        description: Résumé lisible de l'événement.
        data: Valeurs utiles associées, ou None si aucune.
        timestamp: Heure ISO 8601 à utiliser, ou l'heure UTC actuelle.

    Returns:
        dict: Événement sérialisable en JSON.

    Raises:
        ValueError: Si le timestamp fourni n'est pas une date ISO valide.
    """
    return {
        "id": str(uuid.uuid4()),
        "type": event_type,
        "source": source,
        "timestamp": normalize_timestamp(timestamp),
        "severity": severity,
        "description": description,
        "data": data if data is not None else {},
    }


def create_service_events(services, timestamp=None):
    """Crée un événement distinct pour chaque service arrêté ou en échec.

    Args:
        services: Bloc services produit par le collecteur système.
        timestamp: Heure ISO 8601 commune aux événements.

    Returns:
        list[dict]: Événements pour les états inactive et failed.
    """
    events = []
    if not isinstance(services, dict) or not services.get("available"):
        return events

    for service in services.get("items", []):
        state = str(service.get("active_state", "")).lower()
        if state not in ("inactive", "failed"):
            continue

        service_name = service.get("name")
        if not service_name:
            continue

        if state == "failed":
            event_type = "service_failed"
            severity = "critical"
            description = "Le service {} est en échec.".format(service_name)
        else:
            event_type = "service_stopped"
            severity = "warning"
            description = "Le service {} est arrêté.".format(service_name)

        events.append(
            create_event(
                event_type,
                "systemd",
                severity,
                description,
                {
                    "service": service_name,
                    "active_state": state,
                    "sub_state": service.get("sub_state"),
                },
                timestamp,
            )
        )

    return events


def create_change_events(changes, timestamp=None):
    """Convertit les changements logiciels en événements informatifs.

    Args:
        changes: Changements retournés par le comparateur d'inventaires.
        timestamp: Heure ISO 8601 commune aux événements.

    Returns:
        list[dict]: Un événement par changement détecté.
    """
    events = []
    for change in changes:
        name = change.get("name") or "Logiciel inconnu"
        events.append(
            create_event(
                change.get("type", "software_change"),
                "software_inventory",
                "info",
                "Changement détecté pour {}.".format(name),
                change,
                timestamp,
            )
        )
    return events


def create_error_events(errors, timestamp=None):
    """Crée un événement pour chaque erreur normalisée.

    Args:
        errors: Erreurs normalisées produites par le moteur.
        timestamp: Heure ISO 8601 commune aux événements.

    Returns:
        list[dict]: Événements de collecte ou de traitement, de gravité error.
    """
    events = []
    for error in errors:
        source = error.get("source", "unknown")
        is_collection_error = source.startswith(
            ("system_collector", "software_inventory")
        )
        event_type = (
            "collection_error" if is_collection_error else "processing_error"
        )
        events.append(
            create_event(
                event_type,
                source,
                "error",
                error.get("message", ""),
                error,
                timestamp,
            )
        )
    return events
