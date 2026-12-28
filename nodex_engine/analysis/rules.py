"""Règles déterministes qui transforment les événements en incidents."""

from copy import deepcopy
from datetime import datetime
import math
from numbers import Real

from nodex_engine.analysis.incidents import (
    find_service,
    incident_key,
    section_is_available,
    service_collection_available,
    service_key,
)
from nodex_engine.processing.normalization import normalize_timestamp


def normalize_monitored_services(services):
    """Valide et normalise la liste des services surveillés.

    Args:
        services: Liste, tuple ou ensemble de noms de services.

    Returns:
        dict: Noms normalisés associés au nom fourni par l'appelant.

    Raises:
        ValueError: Si un nom de service est invalide.
    """
    if services is None:
        services = ()
    if isinstance(services, str) or not isinstance(
        services,
        (list, tuple, set),
    ):
        raise ValueError("monitored_services doit être une liste de noms.")

    normalized_services = {}
    values = sorted(services) if isinstance(services, set) else services
    for service in values:
        key = service_key(service)
        if key is None:
            raise ValueError("Chaque service surveillé doit avoir un nom.")
        normalized_services.setdefault(key, service.strip())
    return normalized_services


def missing_monitored_services(report, monitored_services):
    """Liste les services surveillés absents d'une liste systemd disponible."""
    if not service_collection_available(report):
        return []

    metrics = report["metrics"]
    service_items = metrics["services"]["items"]
    available_names = {
        service_key(service.get("name"))
        for service in service_items
        if isinstance(service, dict)
    }
    return [
        display_name
        for key, display_name in monitored_services.items()
        if key not in available_names
    ]


def detect_candidates(
    report,
    reports,
    monitored_services,
    required_measurements,
    max_gap_seconds,
    report_timestamp,
):
    """Applique les règles et retourne les problèmes à créer ou actualiser.

    Args:
        report: Rapport Data Engine courant.
        reports: Rapports distincts, ordonnés chronologiquement.
        monitored_services: Noms normalisés des services surveillés.
        required_measurements: Nombre de mesures consécutives requis.
        max_gap_seconds: Écart maximal entre deux mesures consécutives.
        report_timestamp: Timestamp UTC normalisé du rapport courant.

    Returns:
        list[dict]: Candidats incidents uniques pour ce rapport.
    """
    candidates = {}
    for section, event_type in (
        ("cpu", "cpu_high"),
        ("memory", "memory_high"),
    ):
        measurements = _consecutive_high_measurements(
            reports,
            section,
            event_type,
            required_measurements,
            max_gap_seconds,
        )
        if not measurements:
            continue

        latest_event = measurements[-1][1]
        candidate = _candidate(
            event_type,
            section,
            section,
            latest_event,
            [
                _evidence(timestamp, event)
                for timestamp, event in measurements
            ],
        )
        _add_candidate(candidates, candidate)

    _add_disk_candidates(candidates, report, report_timestamp)
    _add_service_candidates(
        candidates,
        report,
        monitored_services,
        report_timestamp,
    )
    return list(candidates.values())


def _consecutive_high_measurements(
    reports,
    section,
    event_type,
    required_measurements,
    max_gap_seconds,
):
    """Retourne les mesures élevées consécutives si le compte suffit."""
    streak = []
    previous_time = None

    for report in reports:
        sample = _high_measurement(report, section, event_type)
        if sample is None:
            streak = []
            previous_time = None
            continue

        report_timestamp, event = sample
        current_time = datetime.fromisoformat(
            report_timestamp.replace("Z", "+00:00")
        )
        if (
            previous_time is not None
            and (current_time - previous_time).total_seconds()
            > max_gap_seconds
        ):
            streak = []

        streak.append((report_timestamp, event))
        previous_time = current_time

    if len(streak) < required_measurements:
        return []
    return streak[-required_measurements:]


def _high_measurement(report, section, event_type):
    """Valide un événement haut par sa métrique et son seuil documenté."""
    if not section_is_available(report, section):
        return None

    metrics = report.get("metrics")
    metric_data = metrics.get(section) if isinstance(metrics, dict) else None
    usage = _number(
        metric_data.get("usage_percent")
        if isinstance(metric_data, dict)
        else None
    )
    if usage is None:
        return None

    events = report.get("events")
    if not isinstance(events, list):
        return None

    for event in events:
        if not isinstance(event, dict) or event.get("type") != event_type:
            continue
        data = event.get("data")
        threshold = _number(
            data.get("threshold_percent") if isinstance(data, dict) else None
        )
        if threshold is not None and usage >= threshold:
            return normalize_timestamp(report["timestamp"]), event
    return None


def _add_disk_candidates(candidates, report, report_timestamp):
    """Crée un incident disque immédiatement si son événement est confirmé."""
    if not section_is_available(report, "disk"):
        return

    metrics = report.get("metrics")
    disk_data = metrics.get("disk") if isinstance(metrics, dict) else None
    partitions = (
        disk_data.get("partitions")
        if isinstance(disk_data, dict)
        else None
    )
    if not isinstance(partitions, list):
        return

    events = report.get("events")
    if not isinstance(events, list):
        return

    for event in events:
        if (
            not isinstance(event, dict)
            or event.get("type") != "disk_almost_full"
        ):
            continue
        data = event.get("data")
        if not isinstance(data, dict):
            continue

        mountpoint = data.get("mountpoint")
        threshold = _number(data.get("threshold_percent"))
        partition = _find_partition(partitions, mountpoint)
        usage = (
            _number(partition.get("usage_percent"))
            if partition is not None
            else None
        )
        if (
            not isinstance(mountpoint, str)
            or threshold is None
            or usage is None
            or usage < threshold
        ):
            continue

        candidate = _candidate(
            "disk_almost_full",
            "disk",
            mountpoint,
            event,
            [_evidence(report_timestamp, event)],
        )
        if candidate is not None:
            _add_candidate(candidates, candidate)


def _find_partition(partitions, mountpoint):
    """Trouve une partition unique correspondant au point de montage."""
    if not isinstance(mountpoint, str):
        return None
    expected = _path_key(mountpoint)
    matches = [
        partition
        for partition in partitions
        if isinstance(partition, dict)
        and _path_key(partition.get("mountpoint")) == expected
    ]
    return matches[0] if expected is not None and len(matches) == 1 else None


def _add_service_candidates(
    candidates,
    report,
    monitored_services,
    report_timestamp,
):
    """Crée des incidents service seulement pour la liste surveillée."""
    if not service_collection_available(report):
        return

    events = report.get("events")
    if not isinstance(events, list):
        return

    for event in events:
        if not isinstance(event, dict):
            continue
        event_type = event.get("type")
        if event_type not in ("service_stopped", "service_failed"):
            continue

        data = event.get("data")
        name = data.get("service") if isinstance(data, dict) else None
        key = service_key(name)
        if key not in monitored_services:
            continue

        service = find_service(report, name)
        if service is None:
            continue
        state = service.get("active_state")
        expected_state = {
            "service_stopped": "inactive",
            "service_failed": "failed",
        }[event_type]
        if state != expected_state:
            continue

        candidate = _candidate(
            "service_state",
            "systemd",
            service.get("name"),
            event,
            [_evidence(report_timestamp, event)],
        )
        if candidate is not None:
            _add_candidate(candidates, candidate)


def _candidate(incident_type, source, resource, event, evidence):
    """Construit un candidat avec les informations réellement fournies."""
    severity = event.get("severity")
    if not isinstance(severity, str):
        return None
    return {
        "type": incident_type,
        "source": source,
        "resource": resource,
        "severity": severity,
        "evidence": evidence,
    }


def _evidence(timestamp, event):
    """Copie un événement pour isoler les objets de la preuve."""
    return {"timestamp": timestamp, "event": deepcopy(event)}


def _add_candidate(candidates, candidate):
    """Conserve une seule entrée pour le même problème et la même ressource."""
    if candidate is None:
        return
    candidates.setdefault(incident_key(candidate), candidate)


def _number(value):
    """Retourne un nombre fini ou None si la valeur est indisponible."""
    if isinstance(value, bool) or not isinstance(value, Real):
        return None
    try:
        value = float(value)
    except (OverflowError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _path_key(value):
    """Normalise un point de montage afin de le comparer."""
    if not isinstance(value, str):
        return None
    normalized = value.replace("\\", "/")
    if normalized == "/":
        return normalized
    return normalized.rstrip("/")
