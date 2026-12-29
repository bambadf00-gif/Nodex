"""Tests simulés de l'API FastAPI NODEX."""

from fastapi.testclient import TestClient
import pytest

from backend.app import main


API_TOKEN = "test-only-node-api-token"


def _report(timestamp, cpu=20.0):
    """Construit un petit rapport au format du Data Engine."""
    events = []
    if cpu >= 80.0:
        events.append(
            {
                "id": "cpu-" + timestamp,
                "type": "cpu_high",
                "source": "cpu",
                "timestamp": timestamp,
                "severity": "warning",
                "description": "Seuil CPU dépassé.",
                "data": {
                    "usage_percent": cpu,
                    "threshold_percent": 80.0,
                },
            }
        )

    return {
        "timestamp": timestamp,
        "system": {"hostname": "test-server"},
        "metrics": {
            "cpu": {"usage_percent": cpu},
            "memory": {"usage_percent": 20.0},
            "disk": {"partitions": []},
            "services": {"available": True, "items": []},
        },
        "events": events,
        "errors": [],
        "sources": {"system_collector": {"status": "available"}},
    }


@pytest.fixture(autouse=True)
def reset_api_state(monkeypatch):
    """Isole l'historique en mémoire entre les tests."""
    app_state = main.app.state
    app_state.history = {"reports": [], "incidents": []}
    monkeypatch.setenv("NODEX_API_TOKEN", API_TOKEN)
    monkeypatch.setattr(main, "collect_log_alerts", lambda: [])


def test_status_endpoint_requires_a_valid_bearer_token(monkeypatch):
    """Une requête non autorisée ne lance aucune collecte."""
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: pytest.fail("La collecte ne doit pas être appelée."),
    )

    with TestClient(main.app) as client:
        response = client.get("/api/v1/status")

    assert response.status_code == 401


def test_status_endpoint_returns_real_report_and_incident_analysis(
    monkeypatch,
):
    """L'API assemble la collecte et les incidents sans accès système."""
    current_report = _report("2026-12-28T12:00:00Z")
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: current_report,
    )

    with TestClient(main.app) as client:
        response = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )

    assert response.status_code == 200
    result = response.json()
    assert result["simulation"] is False
    assert result["report"] == current_report
    assert result["analysis"]["incidents"] == []
    assert result["alerts"] == []
    assert result["alerts_error"] is None
    assert result["timestamp"] == current_report["timestamp"]


def test_status_endpoint_surfaces_journal_unavailability(monkeypatch):
    """Un échec de lecture journalctl est signalé, pas caché."""
    def fail_to_read_journal():
        raise main.JournalUnavailable()

    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: _report("2026-12-28T12:00:00Z"),
    )
    monkeypatch.setattr(
        main,
        "collect_log_alerts",
        fail_to_read_journal,
    )

    with TestClient(main.app) as client:
        response = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )

    assert response.status_code == 200
    assert response.json()["alerts"] == []
    assert "journalctl indisponible" in response.json()["alerts_error"]


def test_status_endpoint_keeps_recent_measurements_for_cpu_incidents(
    monkeypatch,
):
    """La troisième mesure CPU élevée déclenche un incident persistant."""
    reports = [
        _report("2026-12-28T12:00:00Z", cpu=90.0),
        _report("2026-12-28T12:01:00Z", cpu=90.0),
        _report("2026-12-28T12:02:00Z", cpu=90.0),
    ]
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: reports.pop(0),
    )

    with TestClient(main.app) as client:
        for _ in range(3):
            response = client.get(
                "/api/v1/status",
                headers={"Authorization": "Bearer " + API_TOKEN},
            )
            assert response.status_code == 200

    assert response.json()["analysis"]["incidents"][0]["type"] == "cpu_high"
    assert len(main.app.state.history["reports"]) == 2
