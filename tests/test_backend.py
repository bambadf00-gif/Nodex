"""Tests simulés de l'API FastAPI NODEX."""

from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from backend.app import main


API_TOKEN = "test-only-node-api-token"


def _report(timestamp, cpu=20.0, nginx_state=None):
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
            "services": {
                "available": True,
                "items": (
                    [
                        {
                            "name": "nginx.service",
                            "active_state": nginx_state,
                            "sub_state": nginx_state,
                        }
                    ]
                    if nginx_state is not None
                    else []
                ),
            },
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
    app_state.pending_action = None
    app_state.action_in_progress = False
    app_state.suppressed_nginx_state = None
    app_state.action_history = []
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


def test_inactive_nginx_creates_a_single_p2_action_proposal(monkeypatch):
    """Un nginx inactif produit une proposition P2 avec argv fixe."""
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: _report("2026-12-29T12:00:00Z", nginx_state="inactive"),
    )

    with TestClient(main.app) as client:
        response = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )
        repeated = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )

    assert response.status_code == 200
    proposal_alert = next(
        alert
        for alert in response.json()["alerts"]
        if alert["title"] == "Service nginx indisponible"
    )
    repeated_alert = next(
        alert
        for alert in repeated.json()["alerts"]
        if alert["title"] == "Service nginx indisponible"
    )
    assert proposal_alert["priority"] == "P2"
    assert proposal_alert["action"]["command"] == (
        "sudo -n /usr/bin/systemctl restart nginx.service"
    )
    assert proposal_alert["action"]["proposal_id"] == (
        repeated_alert["action"]["proposal_id"]
    )


def test_approval_runs_only_fixed_commands_verifies_and_consumes_proposal(
    monkeypatch,
):
    """L'approbation exécute les argv constants, vérifie et devient à usage unique."""
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: _report("2026-12-29T12:00:00Z", nginx_state="failed"),
    )
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout="active\n",
            stderr="",
        )

    monkeypatch.setattr(main.subprocess, "run", fake_run)

    with TestClient(main.app) as client:
        status = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )
        proposal = next(
            alert
            for alert in status.json()["alerts"]
            if alert["title"] == "Service nginx indisponible"
        )["action"]["proposal_id"]
        response = client.post(
            "/api/v1/actions/decide",
            headers={"Authorization": "Bearer " + API_TOKEN},
            json={"proposal_id": proposal, "decision": "approve"},
        )
        reused = client.post(
            "/api/v1/actions/decide",
            headers={"Authorization": "Bearer " + API_TOKEN},
            json={"proposal_id": proposal, "decision": "approve"},
        )

    assert response.status_code == 200
    assert response.json()["status"] == "success"
    assert response.json()["action_history"][0]["decision"] == "approved"
    assert "actif" in response.json()["action_history"][0]["result"]
    assert calls[0][0] == (
        "sudo",
        "-n",
        "/usr/bin/systemctl",
        "restart",
        "nginx.service",
    )
    assert calls[1][0] == (
        "/usr/bin/systemctl",
        "is-active",
        "nginx.service",
    )
    assert all(call[1]["shell"] is False for call in calls)
    assert reused.status_code == 409
    assert len(calls) == 2


def test_refusal_records_decision_and_suppresses_same_failed_state(monkeypatch):
    """Le refus est historisé sans commande et ne repropose pas le même état."""
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: _report("2026-12-29T12:00:00Z", nginx_state="failed"),
    )
    monkeypatch.setattr(
        main.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail(
            "Aucune commande ne doit être lancée après un refus."
        ),
    )

    with TestClient(main.app) as client:
        status = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )
        proposal = next(
            alert
            for alert in status.json()["alerts"]
            if alert["title"] == "Service nginx indisponible"
        )["action"]["proposal_id"]
        response = client.post(
            "/api/v1/actions/decide",
            headers={"Authorization": "Bearer " + API_TOKEN},
            json={"proposal_id": proposal, "decision": "reject"},
        )
        after_refusal = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )

    assert response.status_code == 200
    assert response.json()["status"] == "refused"
    assert "aucune commande" in response.json()["result"]
    assert response.json()["action_history"][0]["decision"] == "refused"
    assert not any(
        alert["title"] == "Service nginx indisponible"
        for alert in after_refusal.json()["alerts"]
    )


def test_action_decision_requires_token_and_rejects_command_parameters(
    monkeypatch,
):
    """L'API refuse une approbation sans jeton ou avec des paramètres libres."""
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: _report("2026-12-29T12:00:00Z", nginx_state="inactive"),
    )
    with TestClient(main.app) as client:
        status = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )
        proposal = next(
            alert
            for alert in status.json()["alerts"]
            if alert["title"] == "Service nginx indisponible"
        )["action"]["proposal_id"]
        unauthenticated = client.post(
            "/api/v1/actions/decide",
            json={"proposal_id": proposal, "decision": "approve"},
        )
        extra_parameter = client.post(
            "/api/v1/actions/decide",
            headers={"Authorization": "Bearer " + API_TOKEN},
            json={
                "proposal_id": proposal,
                "decision": "approve",
                "command": "arbitrary",
            },
        )

    assert unauthenticated.status_code == 401
    assert extra_parameter.status_code == 422


def test_approval_is_failed_if_nginx_is_not_active_after_restart(monkeypatch):
    """La décision échoue si la vérification systemctl ne voit pas nginx actif."""
    monkeypatch.setattr(
        main,
        "collect_data_report",
        lambda: _report("2026-12-29T12:00:00Z", nginx_state="inactive"),
    )
    results = iter(
        [
            SimpleNamespace(returncode=0, stdout="", stderr=""),
            SimpleNamespace(returncode=3, stdout="failed\n", stderr=""),
        ]
    )
    monkeypatch.setattr(
        main.subprocess,
        "run",
        lambda *args, **kwargs: next(results),
    )

    with TestClient(main.app) as client:
        status = client.get(
            "/api/v1/status",
            headers={"Authorization": "Bearer " + API_TOKEN},
        )
        proposal = next(
            alert
            for alert in status.json()["alerts"]
            if alert["title"] == "Service nginx indisponible"
        )["action"]["proposal_id"]
        response = client.post(
            "/api/v1/actions/decide",
            headers={"Authorization": "Bearer " + API_TOKEN},
            json={"proposal_id": proposal, "decision": "approve"},
        )

    assert response.status_code == 200
    assert response.json()["status"] == "failed"
    assert "n'est pas actif" in response.json()["result"]
    assert response.json()["action_history"][0]["date"]


def test_nginx_is_always_included_in_monitored_services(monkeypatch):
    """La configuration garde nginx surveillé même sans le nommer."""
    monkeypatch.setenv("NODEX_MONITORED_SERVICES", "ssh")

    assert main._monitored_services() == ["ssh", "nginx.service"]
