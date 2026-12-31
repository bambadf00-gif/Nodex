"""Tests of the agent boundary outside FastAPI and frontend."""

from pathlib import Path
from concurrent.futures import TimeoutError

import pytest

from agent.core.agent_service import AgentService
from backend.app.services.agent_gateway import AgentGateway


class JournalUnavailableForTest(RuntimeError):
    pass


def _agent():
    def report_collector():
        return {
            "timestamp": "2026-12-31T03:00:00Z",
            "metrics": {},
        }

    def incident_analyzer(report, history=None, monitored_services=()):
        return {
            "incidents": [],
            "summary": {"active_incidents": 0},
        }

    def log_alert_collector():
        return []

    return AgentService(
        report_collector=report_collector,
        incident_analyzer=incident_analyzer,
        log_alert_collector=log_alert_collector,
        log_unavailable_exception=JournalUnavailableForTest,
    )


def test_agent_service_runs_without_fastapi():
    status = _agent().collect_status(
        history={"reports": [], "incidents": []},
        monitored_services=["nginx.service"],
    )
    assert status["report"]["timestamp"].endswith("Z")
    assert status["analysis"]["summary"]["active_incidents"] == 0
    assert status["alerts"] == []


def test_agent_standalone_result_shape(monkeypatch):
    from agent import main as agent_main

    monkeypatch.setattr(
        agent_main,
        "collect_data_report",
        lambda: {
            "timestamp": "2026-12-31T03:00:00Z",
            "metrics": {},
        },
    )
    monkeypatch.setattr(
        agent_main,
        "analyze_report",
        lambda *_args, **_kwargs: {
            "incidents": [],
            "summary": {"active_incidents": 0},
        },
    )

    result = agent_main.main(["--once"])

    assert result == 0


def test_agent_can_generate_human_approval_proposal():
    proposal = _agent().propose_action(
        {"id": "alert-1"},
        "nginx_restart",
        {},
    )
    assert proposal["requires_human_approval"] is True
    assert proposal["action_type"] == "nginx_restart"


def test_agent_rejects_unknown_action_proposal():
    with pytest.raises(ValueError, match="non autorisé"):
        _agent().propose_action(
            {"id": "alert-1"},
            "arbitrary_shell",
            {"command": "rm -rf /"},
        )


def test_agent_gateway_validates_history_and_services():
    gateway = AgentGateway(
        report_collector=lambda: {},
        incident_analyzer=lambda *_args, **_kwargs: {},
        log_alert_collector=lambda: [],
    )
    with pytest.raises(ValueError, match="Historique"):
        gateway.collect_status(history=None, monitored_services=[])
    with pytest.raises(ValueError, match="Services"):
        gateway.collect_status(
            history={"reports": [], "incidents": []},
            monitored_services="nginx.service",
        )


def test_gateway_exposes_non_executing_agent_interface():
    gateway = AgentGateway(
        report_collector=lambda: {},
        incident_analyzer=lambda *_args, **_kwargs: {},
        log_alert_collector=lambda: [],
    )
    proposal = gateway.propose_action(
        {"id": "alert-1"},
        "dns_flush_cache",
        {},
    )
    verification = gateway.verify_intervention(
        "dns_flush_cache",
        {"dns": "failed"},
        {"dns": "resolved"},
    )
    assert proposal["requires_human_approval"] is True
    assert verification["resolved"] is True


def test_agent_gateway_handles_communication_failure():
    def failing_collector():
        raise RuntimeError("collecte échouée")

    gateway = AgentGateway(
        report_collector=failing_collector,
        incident_analyzer=lambda *_args, **_kwargs: {},
        log_alert_collector=lambda: [],
    )
    with pytest.raises(RuntimeError, match="Agent indisponible"):
        gateway.collect_status(
            history={"reports": [], "incidents": []},
            monitored_services=[],
        )


def test_agent_gateway_handles_timeout(monkeypatch):
    import agent.core.agent_service as agent_module

    gateway = AgentGateway(
        report_collector=lambda: {},
        incident_analyzer=lambda *_args, **_kwargs: {},
        log_alert_collector=lambda: [],
        timeout_seconds=0.01,
    )
    original_collect_status = agent_module.AgentService.collect_status

    def slow_collect_status(self, history, monitored_services):
        import time

        time.sleep(0.05)
        return {
            "report": {},
            "analysis": {},
            "alerts": [],
            "alerts_error": None,
        }

    monkeypatch.setattr(
        agent_module.AgentService,
        "collect_status",
        slow_collect_status,
    )
    with pytest.raises(TimeoutError, match="[Cc]ommunication"):
        gateway.collect_status(
            history={"reports": [], "incidents": []},
            monitored_services=[],
        )


def test_agent_package_does_not_import_backend_or_fastapi():
    agent_root = Path(__file__).resolve().parents[1] / "agent"
    forbidden = ("backend.app", "fastapi", "frontend")
    for path in agent_root.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert all(token not in source for token in forbidden)


def test_backend_action_control_rejects_unknown_actions():
    from backend.app.services.action_control import validate_action_request

    with pytest.raises(ValueError, match="non autorisée"):
        validate_action_request("arbitrary_shell", {"command": "id"})


def test_backend_action_control_validates_interface():
    from backend.app.services.action_control import validate_action_request

    proposal = validate_action_request(
        "network_reconfigure",
        {"interface": "eth1"},
    )
    assert proposal["requires_human_approval"] is True
