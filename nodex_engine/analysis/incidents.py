"""Création, mise à jour et résolution des incidents NODEX."""

from copy import deepcopy
import math
from numbers import Real
import uuid

from nodex_engine.processing.normalization import normalize_timestamp

MAX_EVIDENCE = 20


def service_key(name):
    """Normalise un nom de service et son suffixe facultatif .service."""
    if not isinstance(name, str) or not name.strip():
        return None
    normalized = name.strip()
    if normalized.endswith(".service"):
        normalized = normalized[:-len(".service")]
    return normalized


def service_collection_available(report):
    """Vérifie que la liste systemd est réellement disponible."""
    metrics = report.get("metrics")
    services = metrics.get("services") if isinstance(metrics, dict) else None
    return (
        isinstance(services, dict)
        and services.get("available") is True
        and isinstance(services.get("items"), list)
        and _section_succeeded(report, "services")
    )


def find_service(report, name):
    """Retourne un service unique en normalisant les suffixes systemd."""
    if not service_collection_available(report):
        return None

    metrics = report["metrics"]
    services = metrics["services"]
    expected = service_key(name)
    matches = [
        service
        for service in services["items"]
        if isinstance(service, dict)
        and service_key(service.get("name")) == expected
    ]
    return matches[0] if expected is not None and len(matches) == 1 else None


def metric_value(report, section, field):
    """Retourne une mesure seulement si sa section a pu être collectée."""
    if not _section_succeeded(report, section):
        return None

    metrics = report.get("metrics")
    data = metrics.get(section) if isinstance(metrics, dict) else None
    if not isinstance(data, dict):
        return None
    return _number(data.get(field))


def section_is_available(report, section):
    """Indique si une section peut être utilisée pour confirmer un état."""
    return _section_succeeded(report, section)


def incident_key(incident):
    """Construit l'identité stable d'un problème et de sa ressource."""
    incident_type = incident.get("type")
    resource = incident.get("resource")
    if incident_type == "service_state":
        resource = service_key(resource)
    elif isinstance(resource, str):
        resource = _path_key(resource)
    return incident_type, resource


def validate_incident_history(incidents):
    """Valide et copie la liste d'incidents fournie par l'appelant.

    Args:
        incidents: Liste d'incidents issue d'un appel précédent.

    Returns:
        list[dict]: Copie indépendante des incidents.

    Raises:
        ValueError: Si un incident d'historique n'a pas les champs requis.
    """
    if not isinstance(incidents, list):
        raise ValueError("history.incidents doit être une liste.")

    copied_incidents = []
    seen_ids = set()
    active_keys = set()

    for incident in incidents:
        if not isinstance(incident, dict):
            raise ValueError(
                "Chaque incident d'historique doit être un objet."
            )
        required_fields = (
            "id",
            "type",
            "source",
            "resource",
            "severity",
            "status",
            "first_detected",
            "last_detected",
            "evidence",
        )
        if any(field not in incident for field in required_fields):
            raise ValueError(
                "Un incident d'historique ne respecte pas le schéma."
            )
        if not isinstance(incident["id"], str) or not incident["id"]:
            raise ValueError(
                "L'identifiant d'un incident doit être une chaîne."
            )
        for field in ("type", "source", "severity", "resource"):
            if not isinstance(incident[field], str) or not incident[field]:
                raise ValueError(
                    "Le champ incident.{} doit être une chaîne non vide."
                    .format(field)
                )
        if incident["status"] not in ("active", "resolved"):
            raise ValueError(
                "Le statut d'un incident doit être active ou resolved."
            )
        if not isinstance(incident["evidence"], list):
            raise ValueError("incident.evidence doit être une liste.")
        for field in ("first_detected", "last_detected"):
            if not isinstance(incident[field], str):
                raise ValueError(
                    "incident.{} doit être une date ISO 8601.".format(field)
                )
            normalize_timestamp(incident[field])
        for item in incident["evidence"]:
            if not isinstance(item, dict):
                raise ValueError(
                    "Chaque preuve d'incident doit être un objet."
                )
            if not isinstance(item.get("timestamp"), str):
                raise ValueError(
                    "Chaque preuve doit contenir un timestamp ISO 8601."
                )
            normalize_timestamp(item["timestamp"])
            if "event" in item and not isinstance(item["event"], dict):
                raise ValueError("La preuve event doit être un objet.")

        incident_copy = deepcopy(incident)
        if incident_copy["id"] in seen_ids:
            continue
        seen_ids.add(incident_copy["id"])

        if incident_copy["status"] == "active":
            identity = incident_key(incident_copy)
            if identity in active_keys:
                continue
            active_keys.add(identity)

        copied_incidents.append(incident_copy)

    return copied_incidents


def update_incidents(
    previous_incidents,
    candidates,
    report,
    report_timestamp,
):
    """Met à jour les incidents existants et résout ceux qui sont rétablis.

    Args:
        previous_incidents: Copie validée des incidents précédents.
        candidates: Problèmes détectés dans la collecte actuelle.
        report: Rapport Data Engine courant.
        report_timestamp: Timestamp UTC normalisé du rapport.

    Returns:
        list[dict]: Incidents actifs et résolus, sans modifier les entrées.
    """
    incidents = previous_incidents
    active_by_key = {
        incident_key(incident): incident
        for incident in incidents
        if incident["status"] == "active"
    }
    observed_keys = set()

    for candidate in candidates:
        identity = incident_key(candidate)
        observed_keys.add(identity)
        incident = active_by_key.get(identity)

        if incident is None:
            incident = _new_incident(candidate, report_timestamp)
            incidents.append(incident)
            active_by_key[identity] = incident

        incident["severity"] = candidate["severity"]
        incident["last_detected"] = report_timestamp
        _append_evidence(incident, candidate["evidence"])

    for incident in incidents:
        if incident["status"] != "active":
            continue
        if incident_key(incident) in observed_keys:
            continue

        resolution = _resolution_evidence(
            incident,
            report,
            report_timestamp,
        )
        if resolution is None:
            continue

        incident["status"] = "resolved"
        incident["resolved_at"] = report_timestamp
        _append_evidence(incident, [resolution])

    return incidents


def _new_incident(candidate, timestamp):
    """Construit un nouvel incident avec ses premières preuves."""
    return {
        "id": str(uuid.uuid4()),
        "type": candidate["type"],
        "source": candidate["source"],
        "resource": candidate["resource"],
        "severity": candidate["severity"],
        "status": "active",
        "first_detected": timestamp,
        "last_detected": timestamp,
        "resolved_at": None,
        "evidence": [],
    }


def _append_evidence(incident, evidence_items):
    """Ajoute les preuves inédites et conserve au plus les plus récentes."""
    evidence = incident["evidence"]
    known_items = {
        _evidence_key(item)
        for item in evidence
        if isinstance(item, dict)
    }
    for item in evidence_items:
        copied_item = deepcopy(item)
        identity = _evidence_key(copied_item)
        if identity in known_items:
            continue
        evidence.append(copied_item)
        known_items.add(identity)

    incident["evidence"] = evidence[-MAX_EVIDENCE:]


def _evidence_key(evidence):
    """Construit une clé qui empêche de répéter la même preuve."""
    event = evidence.get("event", {})
    if not isinstance(event, dict):
        event = {}
    return (
        evidence.get("timestamp"),
        evidence.get("kind"),
        event.get("type"),
        event.get("source"),
    )


def _resolution_evidence(incident, report, timestamp):
    """Retourne une preuve de rétablissement uniquement si confirmée."""
    if incident["type"] == "service_state":
        if not service_collection_available(report):
            return None
        service = find_service(report, incident["resource"])
        if service is None or service.get("active_state") != "active":
            return None
        return {
            "timestamp": timestamp,
            "kind": "resolution",
            "source": "systemd",
            "data": {
                "service": service.get("name"),
                "active_state": "active",
            },
        }

    section_by_type = {
        "cpu_high": "cpu",
        "memory_high": "memory",
        "disk_almost_full": "disk",
    }
    section = section_by_type.get(incident["type"])
    if section is None:
        return None

    threshold = _last_threshold(incident)
    if threshold is None:
        return None

    if section == "disk":
        partition = _find_partition(report, incident["resource"])
        if partition is None:
            return None
        usage = _number(partition.get("usage_percent"))
        if usage is None or usage >= threshold:
            return None
        data = {
            "mountpoint": partition.get("mountpoint"),
            "usage_percent": usage,
            "threshold_percent": threshold,
        }
    else:
        usage = metric_value(report, section, "usage_percent")
        if usage is None or usage >= threshold:
            return None
        data = {
            "usage_percent": usage,
            "threshold_percent": threshold,
        }

    return {
        "timestamp": timestamp,
        "kind": "resolution",
        "source": section,
        "data": data,
    }


def _last_threshold(incident):
    """Trouve le seuil réellement utilisé lors de la dernière détection."""
    expected_type = {
        "cpu_high": "cpu_high",
        "memory_high": "memory_high",
        "disk_almost_full": "disk_almost_full",
    }.get(incident["type"])
    if expected_type is None:
        return None

    for evidence in reversed(incident["evidence"]):
        if not isinstance(evidence, dict):
            continue
        event = evidence.get("event")
        if not isinstance(event, dict) or event.get("type") != expected_type:
            continue
        data = event.get("data")
        if isinstance(data, dict):
            return _number(data.get("threshold_percent"))
    return None


def _find_partition(report, mountpoint):
    """Trouve une partition correspondante dans une collecte valide."""
    if not isinstance(mountpoint, str):
        return None

    metrics = report.get("metrics")
    disk = metrics.get("disk") if isinstance(metrics, dict) else None
    if not isinstance(disk, dict) or not _section_succeeded(report, "disk"):
        return None

    expected = _path_key(mountpoint)
    partitions = disk.get("partitions")
    if not isinstance(partitions, list):
        return None

    matches = [
        partition
        for partition in partitions
        if isinstance(partition, dict)
        and _path_key(partition.get("mountpoint")) == expected
    ]
    return matches[0] if len(matches) == 1 else None


def _section_succeeded(report, section):
    """Vérifie qu'une section n'est ni indisponible ni en erreur."""
    sources = report.get("sources")
    system_source = (
        sources.get("system_collector")
        if isinstance(sources, dict)
        else None
    )
    if (
        isinstance(system_source, dict)
        and system_source.get("status") == "unavailable"
    ):
        return False

    errors = report.get("errors", [])
    if not isinstance(errors, list):
        return False
    for error in errors:
        if not isinstance(error, dict):
            continue
        if error.get("source") in (
            "system_collector",
            "system_collector.{}".format(section),
        ):
            return False
    return True


def _number(value):
    """Retourne un nombre fini ou None si la valeur n'est pas exploitable."""
    if isinstance(value, bool) or not isinstance(value, Real):
        return None
    try:
        value = float(value)
    except (OverflowError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _path_key(value):
    """Normalise un point de montage pour la comparaison."""
    if not isinstance(value, str):
        return None
    normalized = value.replace("\\", "/")
    if not normalized:
        return None
    if normalized == "/":
        return normalized
    return normalized.rstrip("/")
