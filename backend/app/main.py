"""API de lecture seule pour consulter l'état du serveur NODEX."""

import os
import secrets
from threading import Lock
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.log_alerts import JournalUnavailable, collect_log_alerts
from nodex_engine.analysis import analyze_report
from nodex_engine.processing import collect_data_report


app = FastAPI(title="NODEX Backend", version="0.1.0")
app.state.history_lock = Lock()
app.state.history = {"reports": [], "incidents": []}

_bearer_scheme = HTTPBearer(auto_error=False)
_REPORT_HISTORY_LIMIT = 2


def _require_api_token(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(
        _bearer_scheme
    ),
):
    """Vérifie le jeton API fourni par l'administrateur."""
    expected_token = os.environ.get("NODEX_API_TOKEN")
    if not expected_token:
        raise HTTPException(
            status_code=503,
            detail="L'authentification de l'API n'est pas configurée.",
        )

    provided_token = (
        credentials.credentials if credentials is not None else ""
    )
    if not secrets.compare_digest(provided_token, expected_token):
        raise HTTPException(
            status_code=401,
            detail="Jeton absent ou invalide.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _monitored_services():
    """Lit la liste facultative des services surveillés depuis l'environnement."""
    configured_services = os.environ.get("NODEX_MONITORED_SERVICES", "")
    return [
        service.strip()
        for service in configured_services.split(",")
        if service.strip()
    ]


@app.get(
    "/api/v1/status",
    dependencies=[Depends(_require_api_token)],
)
def get_server_status():
    """Retourne une collecte réelle et l'analyse déterministe des incidents."""
    with app.state.history_lock:
        report = collect_data_report()
        history = app.state.history
        analysis = analyze_report(
            report,
            history=history,
            monitored_services=_monitored_services(),
        )

        app.state.history = {
            "reports": (history["reports"] + [report])[
                -_REPORT_HISTORY_LIMIT:
            ],
            "incidents": analysis["incidents"],
        }

    try:
        log_alerts = collect_log_alerts()
        log_alerts_error = None
    except JournalUnavailable:
        log_alerts = []
        log_alerts_error = (
            "Lecture de journalctl indisponible (outil absent, "
            "délai dépassé ou accès refusé)."
        )

    return {
        "timestamp": report["timestamp"],
        "simulation": False,
        "report": report,
        "analysis": analysis,
        "alerts": log_alerts,
        "alerts_error": log_alerts_error,
    }
