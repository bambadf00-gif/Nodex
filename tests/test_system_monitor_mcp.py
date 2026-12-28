"""Tests locaux du serveur MCP de démonstration, sans dépendances tierces."""

import json
from pathlib import Path
import subprocess
import sys


SERVER_PATH = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "system-monitor"
    / "mcp_server.py"
)


def _run_server(messages):
    """Envoie des messages JSON-RPC au serveur puis récupère ses réponses."""
    input_text = "\n".join(
        json.dumps(message) for message in messages
    ) + "\n"
    result = subprocess.run(
        [sys.executable, str(SERVER_PATH)],
        input=input_text,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return [json.loads(line) for line in result.stdout.splitlines()]


def test_tool_returns_a_report_marked_as_simulated():
    """Le serveur annonce clairement les données fictives de la démo."""
    responses = _run_server(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_server_status", "arguments": {}},
            },
        ]
    )

    assert [response["id"] for response in responses] == [1, 2, 3]
    assert [
        tool["name"] for tool in responses[1]["result"]["tools"]
    ] == ["get_server_status"]

    content = responses[2]["result"]["content"][0]["text"]
    report = json.loads(content)
    assert report["simulation"] is True
    assert "fictives" in report["simulation_notice"]
    assert report["system"]["hostname"] == "serveur-demo-nodex"


def test_tool_accepts_question_and_rejects_invalid_arguments():
    """Le champ question est accepté; les autres noms/champs sont rejetés."""
    responses = _run_server(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "another_tool", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "get_server_status",
                    "arguments": {"question": "Quel est l'état du serveur ?"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "get_server_status",
                    "arguments": {"command": "not accepted"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "get_server_status",
                    "arguments": ["not", "an", "object"],
                },
            },
        ]
    )

    assert responses[0]["error"]["code"] == -32602
    assert json.loads(
        responses[1]["result"]["content"][0]["text"]
    )["simulation"] is True
    assert responses[2]["error"]["code"] == -32602
    assert responses[3]["error"]["code"] == -32602
