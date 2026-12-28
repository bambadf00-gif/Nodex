"""Tests simulés de la détection déterministe des incidents."""

from copy import deepcopy
import json

import pytest

from nodex_engine.analysis import analyze_report, analyze_report_json


CPU_THRESHOLD = 80.0
MEMORY_THRESHOLD = 85.0
DISK_THRESHOLD = 90.0


def _report(
    timestamp,
    cpu=20.0,
    memory=30.0,
    disk=40.0,
    services=None,
    service_available=True,
    errors=None,
):
    """Construit un rapport factice au format du Data Engine."""
    services = services or []
    errors = errors or []
    metrics = {
        "cpu": {"usage_percent": cpu},
        "memory": {"usage_percent": memory},
        "disk": {
            "partitions": [
                {"mountpoint": "/", "usage_percent": disk}
            ]
        },
        "services": {
            "available": service_available,
            "items": deepcopy(services) if service_available else [],
        },
    }

    events = []
    if cpu >= CPU_THRESHOLD:
        events.append(
            _event(
                "cpu_high",
                "cpu",
                "warning",
                {"usage_percent": cpu, "threshold_percent": CPU_THRESHOLD},
                timestamp,
            )
        )
    if memory >= MEMORY_THRESHOLD:
        events.append(
            _event(
                "memory_high",
                "memory",
                "warning",
                {
                    "usage_percent": memory,
                    "threshold_percent": MEMORY_THRESHOLD,
                },
                timestamp,
            )
        )
    if disk >= DISK_THRESHOLD:
        events.append(
            _event(
                "disk_almost_full",
                "disk",
                "warning",
                {
                    "mountpoint": "/",
                    "usage_percent": disk,
                    "threshold_percent": DISK_THRESHOLD,
                },
                timestamp,
            )
        )

    for service in (services if service_available else []):
        state = service.get("active_state")
        if state not in ("inactive", "failed"):
            continue
        event_type = (
            "service_failed" if state == "failed" else "service_stopped"
        )
        severity = "critical" if state == "failed" else "warning"
        events.append(
            _event(
                event_type,
                "systemd",
                severity,
                {
                    "service": service.get("name"),
                    "active_state": state,
                },
                timestamp,
            )
        )

    return {
        "timestamp": timestamp,
        "system": {"hostname": "test-server"},
        "metrics": metrics,
        "software_inventory": {"software": []},
        "events": events,
        "changes": [],
        "errors": deepcopy(errors),
        "sources": {
            "system_collector": {
                "status": "partial" if errors else "available"
            }
        },
        "summary": {},
    }


def _event(event_type, source, severity, data, timestamp):
    """Construit un événement Data Engine simple."""
    return {
        "id": "{}-{}".format(event_type, timestamp),
        "type": event_type,
        "source": source,
        "timestamp": timestamp,
        "severity": severity,
        "description": "Événement simulé.",
        "data": data,
    }


def _history(reports=(), incidents=None):
    """Retourne l'historique public attendu par l'analyse."""
    return {
        "reports": list(reports),
        "incidents": incidents if incidents is not None else [],
    }


def test_cpu_incident_requires_three_consecutive_high_measurements():
    """Deux mesures ne suffisent pas, la troisième déclenche l'incident."""
    first = _report("2026-12-28T12:00:00Z", cpu=90)
    second = _report("2026-12-28T12:01:00Z", cpu=90)
    third = _report("2026-12-28T12:02:00Z", cpu=90)

    before_threshold = analyze_report(
        second,
        history=_history([first]),
    )
    after_threshold = analyze_report(
        third,
        history=_history([first, second]),
    )

    assert before_threshold["summary"]["active_incidents"] == 0
    assert [item["type"] for item in after_threshold["incidents"]] == [
        "cpu_high"
    ]
    assert len(after_threshold["incidents"][0]["evidence"]) == 3


def test_memory_incident_also_uses_consecutive_measurements():
    """La règle de persistance s'applique également à la RAM."""
    reports = [
        _report("2026-12-28T12:00:00Z", memory=90),
        _report("2026-12-28T12:01:00Z", memory=90),
    ]
    current = _report("2026-12-28T12:02:00Z", memory=90)

    result = analyze_report(current, history=_history(reports))

    assert [item["type"] for item in result["incidents"]] == ["memory_high"]


def test_low_measurement_breaks_cpu_streak():
    """Une mesure CPU basse remet à zéro le compteur consécutif."""
    reports = [
        _report("2026-12-28T12:00:00Z", cpu=90),
        _report("2026-12-28T12:01:00Z", cpu=40),
        _report("2026-12-28T12:02:00Z", cpu=90),
    ]
    current = _report("2026-12-28T12:03:00Z", cpu=90)

    result = analyze_report(current, history=_history(reports))

    assert result["incidents"] == []


def test_cpu_measurements_reset_after_configured_time_gap():
    """Un intervalle supérieur à max_gap_seconds rompt la séquence."""
    reports = [
        _report("2026-12-28T12:00:00Z", cpu=90),
        _report("2026-12-28T12:01:00Z", cpu=90),
    ]
    current = _report("2026-12-28T12:10:00Z", cpu=90)

    result = analyze_report(current, history=_history(reports))

    assert result["incidents"] == []


def test_cpu_collection_error_cannot_count_as_a_measurement():
    """Une mesure touchée par une erreur de collecte n'est pas comptée."""
    reports = [
        _report("2026-12-28T12:00:00Z", cpu=90),
        _report(
            "2026-12-28T12:01:00Z",
            cpu=90,
            errors=[{"source": "system_collector.cpu"}],
        ),
    ]
    current = _report("2026-12-28T12:02:00Z", cpu=90)

    result = analyze_report(current, history=_history(reports))

    assert result["incidents"] == []


def test_disk_incident_is_created_immediately():
    """Une partition dépassant son seuil crée un incident en une collecte."""
    result = analyze_report(_report("2026-12-28T12:00:00Z", disk=95))

    assert [item["type"] for item in result["incidents"]] == [
        "disk_almost_full"
    ]


def test_persistent_disk_problem_updates_one_incident():
    """Un problème toujours présent actualise le même incident."""
    first_report = _report("2026-12-28T12:00:00Z", disk=95)
    first = analyze_report(first_report)
    current_report = _report("2026-12-28T12:01:00Z", disk=96)

    result = analyze_report(
        current_report,
        history=_history([first_report], first["incidents"]),
    )

    assert len(result["incidents"]) == 1
    assert result["incidents"][0]["id"] == first["incidents"][0]["id"]
    assert (
        result["incidents"][0]["last_detected"]
        == current_report["timestamp"]
    )


def test_disk_incident_is_not_resolved_when_partition_is_missing():
    """Une partition absente ne prouve pas le retour à la normale."""
    full_report = _report("2026-12-28T12:00:00Z", disk=95)
    first = analyze_report(full_report)
    missing_partition = _report("2026-12-28T12:01:00Z")
    missing_partition["metrics"]["disk"]["partitions"] = []

    result = analyze_report(
        missing_partition,
        history=_history([full_report], first["incidents"]),
    )

    assert result["incidents"][0]["status"] == "active"


def test_disk_incident_resolves_after_successful_healthy_collection():
    """Une partition saine et collectée correctement résout l'incident."""
    full_report = _report("2026-12-28T12:00:00Z", disk=95)
    first = analyze_report(full_report)
    healthy_report = _report("2026-12-28T12:01:00Z", disk=50)

    result = analyze_report(
        healthy_report,
        history=_history([full_report], first["incidents"]),
    )

    assert result["incidents"][0]["status"] == "resolved"
    assert result["incidents"][0]["resolved_at"] == healthy_report["timestamp"]


def test_service_incidents_are_limited_to_monitored_services():
    """Les services inactive non surveillés ne créent pas d'incident."""
    report = _report(
        "2026-12-28T12:00:00Z",
        services=[
            {"name": "nginx.service", "active_state": "inactive"}
        ],
    )

    result = analyze_report(report, monitored_services=["ssh"])

    assert result["incidents"] == []


def test_service_names_remain_case_sensitive():
    """Les noms systemd conservent leur casse sous Linux."""
    report = _report(
        "2026-12-28T12:00:00Z",
        services=[{"name": "nginx.service", "active_state": "inactive"}],
    )

    result = analyze_report(report, monitored_services=["NGINX"])

    assert result["incidents"] == []
    assert result["missing_monitored_services"] == ["NGINX"]


def test_service_aliases_preserve_incident_across_state_changes():
    """Les alias systemd et états inactive/failed gardent le même incident."""
    inactive_report = _report(
        "2026-12-28T12:00:00Z",
        services=[
            {"name": "nginx.service", "active_state": "inactive"}
        ],
    )
    inactive = analyze_report(
        inactive_report,
        monitored_services=["nginx"],
    )
    incident_id = inactive["incidents"][0]["id"]

    failed_report = _report(
        "2026-12-28T12:01:00Z",
        services=[{"name": "nginx", "active_state": "failed"}],
    )
    failed = analyze_report(
        failed_report,
        history=_history([inactive_report], inactive["incidents"]),
        monitored_services=["nginx.service"],
    )

    assert len(failed["incidents"]) == 1
    assert failed["incidents"][0]["id"] == incident_id
    assert failed["incidents"][0]["severity"] == "critical"


def test_service_incident_resolves_only_when_active_state_is_collected():
    """Un service actif en collecte valide résout l'incident."""
    stopped_report = _report(
        "2026-12-28T12:00:00Z",
        services=[{"name": "nginx.service", "active_state": "failed"}],
    )
    first = analyze_report(
        stopped_report,
        monitored_services=["nginx"],
    )
    active_report = _report(
        "2026-12-28T12:01:00Z",
        services=[{"name": "nginx.service", "active_state": "active"}],
    )

    result = analyze_report(
        active_report,
        history=_history([stopped_report], first["incidents"]),
        monitored_services=["nginx.service"],
    )

    assert result["incidents"][0]["status"] == "resolved"


def test_service_collection_error_does_not_resolve_incident():
    """Une erreur lors de la collecte systemd conserve l'incident actif."""
    stopped_report = _report(
        "2026-12-28T12:00:00Z",
        services=[{"name": "nginx.service", "active_state": "failed"}],
    )
    first = analyze_report(stopped_report, monitored_services=["nginx"])
    uncertain_report = _report(
        "2026-12-28T12:01:00Z",
        services=[{"name": "nginx.service", "active_state": "active"}],
        errors=[{"source": "system_collector.services"}],
    )

    result = analyze_report(
        uncertain_report,
        history=_history([stopped_report], first["incidents"]),
        monitored_services=["nginx"],
    )

    assert result["incidents"][0]["status"] == "active"


def test_missing_monitored_services_are_reported_only_after_successful_scan():
    """Un service manquant est signalé si la liste systemd est disponible."""
    report = _report("2026-12-28T12:00:00Z")
    result = analyze_report(report, monitored_services=["nginx.service"])
    unavailable = _report(
        "2026-12-28T12:01:00Z",
        service_available=False,
    )

    unavailable_result = analyze_report(
        unavailable,
        monitored_services=["nginx"],
    )

    assert result["missing_monitored_services"] == ["nginx.service"]
    assert unavailable_result["missing_monitored_services"] == []


def test_active_service_restart_count_is_not_used_as_restart_history():
    """Les redémarrages ne sont pas déduits d'un état systemd instantané."""
    report = _report(
        "2026-12-28T12:00:00Z",
        services=[
            {
                "name": "nginx.service",
                "active_state": "active",
                "restart_count": 12,
            }
        ],
    )

    result = analyze_report(report, monitored_services=["nginx"])

    assert result["incidents"] == []


def test_identical_timestamp_is_ignored_without_duplicate_evidence():
    """Un rapport répété ne détecte ni ne résout un incident."""
    previous_report = _report("2026-12-28T11:59:00Z", disk=95)
    first = analyze_report(previous_report)
    report = _report("2026-12-28T12:00:00Z", disk=40)
    duplicate = deepcopy(report)

    result = analyze_report(
        duplicate,
        history=_history([report], first["incidents"]),
    )

    assert result["summary"]["duplicate_report"] is True
    assert result["incidents"][0]["status"] == "active"
    assert len(result["incidents"][0]["evidence"]) == 1
    assert (
        result["incidents"][0]["last_detected"]
        == previous_report["timestamp"]
    )


def test_analysis_does_not_mutate_the_report_or_history():
    """Les dictionnaires reçus restent inchangés après l'analyse."""
    first = _report("2026-12-28T12:00:00Z", cpu=90)
    second = _report("2026-12-28T12:01:00Z", cpu=90)
    current = _report("2026-12-28T12:02:00Z", cpu=90)
    history = _history([first, second])
    report_before = deepcopy(current)
    history_before = deepcopy(history)

    analyze_report(current, history=history)

    assert current == report_before
    assert history == history_before


def test_json_api_returns_the_documented_report_shape():
    """La fonction JSON produit un résultat sérialisable et structuré."""
    report = _report("2026-12-28T12:00:00Z", disk=95)

    result = json.loads(analyze_report_json(report))

    assert result["timestamp"] == report["timestamp"]
    assert result["summary"]["total_incidents"] == 1
    assert result["incidents"][0]["type"] == "disk_almost_full"


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"consecutive_measurements": 0}, "consecutive_measurements"),
        ({"max_gap_seconds": -1}, "max_gap_seconds"),
        ({"max_gap_seconds": float("inf")}, "max_gap_seconds"),
        ({"monitored_services": "nginx"}, "monitored_services"),
    ],
)
def test_invalid_options_raise_clear_errors(options, message):
    """Les options incorrectes sont refusées au lieu d'être ignorées."""
    with pytest.raises(ValueError, match=message):
        analyze_report(_report("2026-12-28T12:00:00Z"), **options)


def test_invalid_report_timestamp_is_rejected():
    """Un rapport sans timestamp ISO 8601 avec fuseau est invalide."""
    report = _report("2026-12-28T12:00:00Z")
    report["timestamp"] = "2026-12-28T12:00:00"

    with pytest.raises(ValueError, match="fuseau horaire"):
        analyze_report(report)


def test_invalid_incident_history_is_rejected_with_clear_error():
    """Un incident antérieur incomplet est refusé avec un message explicite."""
    invalid_incident = {
        "id": "previous",
        "type": "disk_almost_full",
        "resource": "/",
        "severity": "warning",
        "status": "active",
        "first_detected": "2026-12-28T11:00:00Z",
        "last_detected": "2026-12-28T11:00:00Z",
        "evidence": [],
    }

    with pytest.raises(ValueError, match="schéma"):
        analyze_report(
            _report("2026-12-28T12:00:00Z"),
            history=_history(incidents=[invalid_incident]),
        )
