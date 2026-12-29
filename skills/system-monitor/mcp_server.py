"""Serveur MCP local qui expose en lecture seule le backend NODEX."""

import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


PROTOCOL_VERSION = "2025-03-26"
TOOL_NAME = "get_server_status"
REQUEST_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


def get_server_status():
    """Récupère un rapport réel du backend NODEX et le réduit au statut utile.

    Raises:
        RuntimeError: Si l'URL ou le jeton ne sont pas configurés.
        ValueError: Si l'URL ou la réponse du backend ne sont pas valides.
        URLError: Si le backend est inaccessible.
        HTTPError: Si le backend refuse ou échoue la requête.
    """
    api_url = os.environ.get("NODEX_API_URL", "").strip()
    api_token = os.environ.get("NODEX_API_TOKEN", "").strip()
    if not api_url:
        raise RuntimeError("La variable NODEX_API_URL n'est pas configurée.")
    if not api_token:
        raise RuntimeError("La variable NODEX_API_TOKEN n'est pas configurée.")
    if any(
        ord(character) < 33 or ord(character) > 126
        for character in api_token
    ):
        raise RuntimeError("NODEX_API_TOKEN contient des caractères invalides.")

    url = _status_endpoint(api_url)
    request = Request(
        url,
        headers={
            "Authorization": "Bearer " + api_token,
            "Accept": "application/json",
        },
        method="GET",
    )
    with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        response_body = response.read(MAX_RESPONSE_BYTES + 1)

    if len(response_body) > MAX_RESPONSE_BYTES:
        raise ValueError("La réponse du backend dépasse la taille maximale.")

    try:
        backend_result = json.loads(response_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Le backend n'a pas retourné un JSON valide.") from error

    return _compact_status(backend_result)


def _status_endpoint(api_url):
    """Valide l'origine configurée et construit l'URL du endpoint statut."""
    parsed_url = urlsplit(api_url)
    if (
        parsed_url.scheme not in ("http", "https")
        or not parsed_url.netloc
        or parsed_url.username
        or parsed_url.password
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError(
            "NODEX_API_URL doit être une URL http(s) d'origine, "
            "sans identifiants."
        )
    return api_url.rstrip("/") + "/api/v1/status"


def _compact_status(backend_result):
    """Ne transmet que les données utiles à une réponse de statut."""
    if not isinstance(backend_result, dict):
        raise ValueError("Le backend doit retourner un objet JSON.")
    if backend_result.get("simulation") is not False:
        raise ValueError(
            "Le backend n'a pas confirmé que les données sont réelles."
        )

    report = backend_result.get("report")
    analysis = backend_result.get("analysis")
    if not isinstance(report, dict) or not isinstance(analysis, dict):
        raise ValueError(
            "La réponse du backend ne respecte pas le schéma NODEX."
        )

    metrics = report.get("metrics")
    if not isinstance(metrics, dict):
        metrics = {}
    inventory = report.get("software_inventory")
    if isinstance(inventory, dict):
        inventory_summary = {
            "total": inventory.get("total"),
            "by_manager": inventory.get("by_manager"),
        }
    else:
        inventory_summary = None

    return {
        "timestamp": backend_result.get("timestamp", report.get("timestamp")),
        "simulation": False,
        "system": report.get("system"),
        "metrics": {
            key: metrics.get(key)
            for key in ("cpu", "memory", "disk", "services")
            if key in metrics
        },
        "software_inventory": inventory_summary,
        "events": report.get("events", []),
        "errors": report.get("errors", []),
        "analysis": {
            "incidents": analysis.get("incidents", []),
            "missing_monitored_services": analysis.get(
                "missing_monitored_services", []
            ),
            "summary": analysis.get("summary", {}),
        },
    }


def _tool_error(request_id, error):
    """Construit une erreur MCP lisible sans exposer l'URL ou le jeton."""
    if isinstance(error, HTTPError):
        message = "Le backend NODEX a répondu HTTP {}.".format(error.code)
    elif isinstance(error, (URLError, OSError)):
        message = "Le backend NODEX est inaccessible."
    else:
        message = str(error)
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "content": [{"type": "text", "text": message}],
            "isError": True,
        },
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
                            "Récupère en lecture seule le statut réel du serveur "
                            "auprès du backend NODEX."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "question": {
                                    "type": "string",
                                    "description": (
                                        "Question facultative; elle ne modifie "
                                        "pas la collecte."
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

        try:
            report = get_server_status()
        except (
            HTTPError,
            URLError,
            OSError,
            RuntimeError,
            ValueError,
        ) as error:
            return _tool_error(request_id, error)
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
