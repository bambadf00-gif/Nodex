"""Tests locaux du pont MCP vers l'API NODEX, sans réseau externe."""

import importlib.util
import json
from pathlib import Path
from urllib.error import URLError

import pytest


SERVER_PATH = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "system-monitor"
    / "mcp_server.py"
)
SPEC = importlib.util.spec_from_file_location("nodex_mcp_server", SERVER_PATH)
mcp_server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mcp_server)


def _backend_result(simulation=False):
    """Construit une réponse simulée au format du backend, pas une collecte."""
    return {
        "timestamp": "2026-12-28T12:00:00Z",
        "simulation": simulation,
        "report": {
            "timestamp": "2026-12-28T12:00:00Z",
            "system": {"hostname": "ubuntu-vm"},
            "metrics": {
                "cpu": {"usage_percent": 20.0},
                "memory": {"usage_percent": 30.0},
                "disk": {"partitions": []},
                "services": {"available": True, "items": []},
                "processes": [{"pid": 42, "name": "not-for-agent"}],
            },
            "software_inventory": {
                "total": 12,
                "by_manager": {"dpkg": 12},
                "software": [{"name": "not-for-agent"}],
            },
            "events": [],
            "errors": [],
        },
        "analysis": {
            "incidents": [],
            "missing_monitored_services": [],
            "summary": {"active_incidents": 0},
        },
    }


class _FakeResponse:
    """Réponse HTTP minimale utilisée par les tests."""

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _size=-1):
        return self.body


@pytest.fixture(autouse=True)
def clear_backend_environment(monkeypatch):
    """Empêche les tests d'utiliser des paramètres réseau de l'hôte."""
    monkeypatch.delenv("NODEX_API_URL", raising=False)
    monkeypatch.delenv("NODEX_API_TOKEN", raising=False)


def _tool_call(arguments=None):
    """Construit une requête tools/call MCP."""
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "get_server_status",
            "arguments": arguments or {},
        },
    }


def test_tool_calls_authenticated_backend_and_returns_real_status(monkeypatch):
    """L'outil envoie un GET Bearer et refuse de prétendre utiliser un mock."""
    monkeypatch.setenv("NODEX_API_URL", "http://ubuntu-vm:8000/")
    monkeypatch.setenv("NODEX_API_TOKEN", "test-token-not-a-secret")
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["method"] = request.get_method()
        captured["timeout"] = timeout
        return _FakeResponse(
            json.dumps(_backend_result()).encode("utf-8")
        )

    monkeypatch.setattr(mcp_server, "urlopen", fake_urlopen)
    response = mcp_server.handle_message(_tool_call())

    assert captured == {
        "url": "http://ubuntu-vm:8000/api/v1/status",
        "authorization": "Bearer test-token-not-a-secret",
        "method": "GET",
        "timeout": 10,
    }
    result = json.loads(response["result"]["content"][0]["text"])
    assert result["simulation"] is False
    assert result["system"]["hostname"] == "ubuntu-vm"
    assert "processes" not in result["metrics"]
    assert "software" not in result["software_inventory"]


def test_tool_reports_missing_backend_configuration_without_secrets():
    """L'absence de configuration donne une erreur sans rapport fictif."""
    response = mcp_server.handle_message(_tool_call())

    assert response["result"]["isError"] is True
    assert "NODEX_API_URL" in response["result"]["content"][0]["text"]
    assert "simulation" not in response["result"]["content"][0]["text"]


def test_tool_does_not_label_simulated_backend_data_as_real(monkeypatch):
    """Le pont refuse une réponse backend marquée comme simulée."""
    monkeypatch.setenv("NODEX_API_URL", "https://ubuntu.example")
    monkeypatch.setenv("NODEX_API_TOKEN", "test-token")
    monkeypatch.setattr(
        mcp_server,
        "urlopen",
        lambda *_args, **_kwargs: _FakeResponse(
            json.dumps(_backend_result(simulation=True)).encode("utf-8")
        ),
    )

    response = mcp_server.handle_message(_tool_call())

    assert response["result"]["isError"] is True
    assert "n'a pas confirmé" in response["result"]["content"][0]["text"]


@pytest.mark.parametrize(
    "api_url",
    [
        "file:///etc/passwd",
        "http://user:password@ubuntu.example",
        "http://ubuntu.example?token=leak",
    ],
)
def test_tool_rejects_unsafe_backend_urls(monkeypatch, api_url):
    """L'URL doit être une origine HTTP sans identifiants ni paramètres."""
    monkeypatch.setenv("NODEX_API_URL", api_url)
    monkeypatch.setenv("NODEX_API_TOKEN", "test-token")

    response = mcp_server.handle_message(_tool_call())

    assert response["result"]["isError"] is True
    assert "NODEX_API_URL" in response["result"]["content"][0]["text"]


def test_tool_hides_backend_connection_details(monkeypatch):
    """Les erreurs réseau ne révèlent ni jeton ni détails de connexion."""
    secret = "test-token-not-a-secret"
    monkeypatch.setenv("NODEX_API_URL", "http://ubuntu-vm:8000")
    monkeypatch.setenv("NODEX_API_TOKEN", secret)

    def failed_request(*_args, **_kwargs):
        raise URLError("failed with token " + secret)

    monkeypatch.setattr(mcp_server, "urlopen", failed_request)
    response = mcp_server.handle_message(_tool_call())
    message = response["result"]["content"][0]["text"]

    assert response["result"]["isError"] is True
    assert message == "Le backend NODEX est inaccessible."
    assert secret not in message


def test_tool_rejects_invalid_arguments_before_http_request(monkeypatch):
    """Le schéma MCP n'autorise aucun argument de commande."""
    monkeypatch.setattr(
        mcp_server,
        "urlopen",
        lambda *_args, **_kwargs: pytest.fail("HTTP ne doit pas être appelé."),
    )

    response = mcp_server.handle_message(_tool_call({"command": "ignored"}))

    assert response["error"]["code"] == -32602
