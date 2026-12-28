"""Interface publique du moteur déterministe de détection d'incidents."""

import json
import math
from numbers import Real

from nodex_engine.analysis.incidents import (
    update_incidents,
    validate_incident_history,
)
from nodex_engine.analysis.rules import (
    detect_candidates,
    missing_monitored_services,
    normalize_monitored_services,
)
from nodex_engine.processing.normalization import normalize_timestamp


def analyze_report(
    report,
    history=None,
    monitored_services=(),
    consecutive_measurements=3,
    max_gap_seconds=300,
):
    """Analyse un rapport Data Engine et retourne l'état des incidents.

    Args:
        report: Rapport retourné par ``collect_data_report``.
        history: Dictionnaire facultatif contenant ``reports`` et
            ``incidents``.
        monitored_services: Noms des services dont l'état doit être suivi.
        consecutive_measurements: Mesures CPU/RAM élevées requises.
        max_gap_seconds: Écart maximal entre mesures successives.

    Returns:
        dict: Timestamp, incidents, services manquants et résumé JSON.

    Raises:
        ValueError: Si le rapport, l'historique ou les options sont invalides.
    """
    _validate_report(report)
    _validate_options(consecutive_measurements, max_gap_seconds)
    monitored = normalize_monitored_services(monitored_services)
    history = _validate_history(history)
    report_timestamp = normalize_timestamp(report.get("timestamp"))
    reports, duplicate_report = _prepare_reports(
        history["reports"],
        report,
        report_timestamp,
    )
    current_report = _report_at_timestamp(reports, report_timestamp)
    previous_incidents = validate_incident_history(history["incidents"])

    candidates = []
    if not duplicate_report:
        candidates = detect_candidates(
            current_report,
            reports,
            monitored,
            consecutive_measurements,
            max_gap_seconds,
            report_timestamp,
        )

    if duplicate_report:
        incidents = previous_incidents
    else:
        incidents = update_incidents(
            previous_incidents,
            candidates,
            current_report,
            report_timestamp,
        )
    missing_services = missing_monitored_services(current_report, monitored)
    active_count = sum(
        incident["status"] == "active" for incident in incidents
    )
    resolved_count = len(incidents) - active_count

    return {
        "timestamp": report_timestamp,
        "incidents": incidents,
        "missing_monitored_services": missing_services,
        "summary": {
            "total_incidents": len(incidents),
            "active_incidents": active_count,
            "resolved_incidents": resolved_count,
            "missing_monitored_services": len(missing_services),
            "duplicate_report": duplicate_report,
        },
    }


def analyze_report_json(
    report,
    history=None,
    monitored_services=(),
    consecutive_measurements=3,
    max_gap_seconds=300,
):
    """Retourne l'analyse des incidents sous forme de texte JSON."""
    return json.dumps(
        analyze_report(
            report,
            history,
            monitored_services,
            consecutive_measurements,
            max_gap_seconds,
        ),
        indent=2,
        ensure_ascii=False,
    )


def _validate_report(report):
    """Vérifie les champs minimums nécessaires d'un rapport."""
    if not isinstance(report, dict):
        raise ValueError("report doit être un objet.")
    if not isinstance(report.get("timestamp"), str):
        raise ValueError("report.timestamp doit être une chaîne ISO 8601.")
    normalize_timestamp(report["timestamp"])
    if "events" in report and not isinstance(report["events"], list):
        raise ValueError("report.events doit être une liste.")


def _validate_options(consecutive_measurements, max_gap_seconds):
    """Valide les seuils de continuité temporelle CPU et mémoire."""
    if (
        isinstance(consecutive_measurements, bool)
        or not isinstance(consecutive_measurements, int)
        or consecutive_measurements < 1
    ):
        raise ValueError(
            "consecutive_measurements doit être un entier positif."
        )

    if (
        isinstance(max_gap_seconds, bool)
        or not isinstance(max_gap_seconds, Real)
    ):
        raise ValueError("max_gap_seconds doit être un nombre positif.")
    try:
        max_gap_seconds = float(max_gap_seconds)
    except (OverflowError, ValueError):
        raise ValueError("max_gap_seconds doit être un nombre positif.")
    if not math.isfinite(max_gap_seconds) or max_gap_seconds < 0:
        raise ValueError("max_gap_seconds doit être un nombre positif.")


def _validate_history(history):
    """Vérifie et copie les listes reçues dans l'historique."""
    if history is None:
        history = {}
    if not isinstance(history, dict):
        raise ValueError("history doit être un objet.")

    reports = history.get("reports", [])
    incidents = history.get("incidents", [])
    if not isinstance(reports, list):
        raise ValueError("history.reports doit être une liste.")
    if not isinstance(incidents, list):
        raise ValueError("history.incidents doit être une liste.")
    return {"reports": list(reports), "incidents": incidents}


def _prepare_reports(previous_reports, current_report, current_timestamp):
    """Trie les rapports par date et ignore les timestamps déjà traités."""
    reports_by_timestamp = {}
    for previous_report in previous_reports:
        _validate_report(previous_report)
        timestamp = normalize_timestamp(previous_report["timestamp"])
        if timestamp > current_timestamp:
            raise ValueError(
                "L'historique ne peut pas contenir un rapport futur."
            )
        reports_by_timestamp.setdefault(timestamp, previous_report)

    duplicate_report = current_timestamp in reports_by_timestamp
    reports_by_timestamp.setdefault(current_timestamp, current_report)
    ordered_reports = [
        reports_by_timestamp[timestamp]
        for timestamp in sorted(reports_by_timestamp)
    ]
    return ordered_reports, duplicate_report


def _report_at_timestamp(reports, timestamp):
    """Retourne le rapport conservé pour un timestamp normalisé."""
    for report in reports:
        if normalize_timestamp(report["timestamp"]) == timestamp:
            return report
    raise ValueError("Le rapport courant est absent de l'historique préparé.")
