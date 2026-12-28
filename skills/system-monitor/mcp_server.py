"""Serveur MCP local qui fournit un rapport NODEX explicitement simulé."""

import json
import sys
from datetime import datetime, timezone


PROTOCOL_VERSION = "2025-03-26"
TOOL_NAME = "get_server_status"


def get_server_status():
    """Construit un exemple de rapport, sans lire la machine réelle."""
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    timestamp = timestamp.replace("+00:00", "Z")

    return {
        "timestamp": timestamp,
        "simulation": True,
        "simulation_notice": (
            "Données fictives de démonstration; elles ne décrivent pas "
            "un serveur réel."
        ),
        "system": {
            "hostname": "serveur-demo-nodex",
            "operating_system": "Ubuntu 24.04 LTS",
            "architecture": "x86_64",
        },
        "metrics": {
            "cpu": {"usage_percent": 17.5, "logical_cores": 4},
            "memory": {"usage_percent": 43.0},
            "disk": [{"mountpoint": "/", "usage_percent": 31.0}],
        },
        "services": [
            {"name": "ssh", "active_state": "active"},
            {"name": "systemd-timesyncd", "active_state": "active"},
        ],
        "events": [],
    }


def _json_rpc_error(request_id, code, message):
    """Crée une réponse d'erreur JSON-RPC."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def handle_message(message):
    """Traite une requête MCP et renvoie sa réponse, ou None pour une notification."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _json_rpc_error(None, -32600, "Invalid Request")

    method = message.get("method")
    request_id = message.get("id")

    if not isinstance(method, str):
        return _json_rpc_error(request_id, -32600, "Invalid Request")

    # Les notifications MCP n'ont pas d'identifiant et ne reçoivent pas de réponse.
    if "id" not in message:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "nodex-system-monitor",
                    "version": "0.1.0",
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "tools": [
                    {
                        "name": TOOL_NAME,
                        "description": (
                            "Retourne un rapport NODEX de démonstration, "
                            "explicitement simulé."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "question": {
                                    "type": "string",
                                    "description": (
                                        "Optional user question; it does not "
                                        "change the simulated report."
                                    ),
                                }
                            },
                            "additionalProperties": False,
                        },
                        "annotations": {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "openWorldHint": False,
                        },
                    }
                ]
            },
        }

    if method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict) or params.get("name") != TOOL_NAME:
            return _json_rpc_error(request_id, -32602, "Unknown tool")

        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return _json_rpc_error(
                request_id,
                -32602,
                "Tool arguments must be a JSON object",
            )
        if set(arguments) - {"question"}:
            return _json_rpc_error(
                request_id,
                -32602,
                "Only the optional question field is accepted",
            )
        if "question" in arguments and not isinstance(
            arguments["question"],
            str,
        ):
            return _json_rpc_error(
                request_id,
                -32602,
                "The question field must be a string",
            )

        report = get_server_status()
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(report, ensure_ascii=False),
                    }
                ]
            },
        }

    return _json_rpc_error(request_id, -32601, "Method not found")


def main():
    """Lit les messages MCP sur stdin et écrit les réponses sur stdout."""
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = _json_rpc_error(None, -32700, "Parse error")
        else:
            response = handle_message(message)

        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
