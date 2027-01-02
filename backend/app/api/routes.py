"""FastAPI routes for the NODEX HTTP API."""

from fastapi import APIRouter, Depends, Request

from backend.app.api.auth import require_api_token
from backend.app.api.schemas import (
    ActionDecision,
    ChatRequest,
    InvestigationRequest,
    AuthRequest,
    RuntimeSettingsUpdate,
    TelegramAdminConfig,
)


router = APIRouter()


@router.get("/api/v1/auth/status")
def auth_status(request: Request):
    from backend.app import runtime as main

    return main.auth_status(request)


@router.post("/api/v1/auth/register")
def register(request: AuthRequest):
    from backend.app import runtime as main

    return main.register_user(request)


@router.post("/api/v1/auth/login")
def login(request: AuthRequest):
    from backend.app import runtime as main

    return main.login_user(request)


@router.post("/api/v1/auth/logout")
def logout(request: Request):
    from backend.app import runtime as main

    return main.logout_user(request)


@router.get("/api/v1/status", dependencies=[Depends(require_api_token)])
def get_server_status():
    from backend.app import runtime as main

    return main.get_server_status()


@router.get(
    "/api/v1/observability",
    dependencies=[Depends(require_api_token)],
)
def get_observability(range: str = "1h"):
    from backend.app import runtime as main

    return main.get_observability(range)


@router.post(
    "/api/v1/investigations",
    dependencies=[Depends(require_api_token)],
)
def start_investigation(request: InvestigationRequest):
    from backend.app import runtime as main

    return main.start_investigation(request)


@router.post(
    "/api/v1/actions/decide",
    dependencies=[Depends(require_api_token)],
)
def decide_action(request: ActionDecision, http_request: Request):
    from backend.app import runtime as main

    return main.decide_action(request, http_request)


@router.post("/api/chat", dependencies=[Depends(require_api_token)])
def chat(request: ChatRequest, http_request: Request):
    from backend.app import runtime as main

    return main.chat(request, http_request)


@router.get(
    "/api/chat/history",
    dependencies=[Depends(require_api_token)],
)
def get_chat_history():
    from backend.app import runtime as main

    return main.get_chat_history()


@router.delete(
    "/api/chat/history",
    dependencies=[Depends(require_api_token)],
)
def delete_chat_history():
    from backend.app import runtime as main

    return main.delete_chat_history()


@router.get(
    "/api/v1/telegram/config",
    dependencies=[Depends(require_api_token)],
)
def get_telegram_config():
    from backend.app import runtime as main

    return main.get_telegram_config()


@router.put(
    "/api/v1/telegram/config",
    dependencies=[Depends(require_api_token)],
)
def save_telegram_config(request: TelegramAdminConfig):
    from backend.app import runtime as main

    return main.save_telegram_config(request)


@router.get(
    "/api/v1/settings",
    dependencies=[Depends(require_api_token)],
)
def get_runtime_settings():
    from backend.app import runtime as main

    return main.get_runtime_settings()


@router.put(
    "/api/v1/settings",
    dependencies=[Depends(require_api_token)],
)
def update_runtime_settings(request: RuntimeSettingsUpdate):
    from backend.app import runtime as main

    return main.update_runtime_settings(request)


@router.get(
    "/api/v1/reports",
    dependencies=[Depends(require_api_token)],
)
def list_daily_reports():
    from backend.app import runtime as main

    return main.list_daily_reports()


@router.post(
    "/api/v1/reports/test",
    dependencies=[Depends(require_api_token)],
)
def test_daily_report():
    from backend.app import runtime as main

    return main.test_daily_report()


@router.get(
    "/api/v1/reports/{report_date}/download",
    dependencies=[Depends(require_api_token)],
)
def download_daily_report(report_date: str):
    from backend.app import runtime as main

    return main.download_daily_report(report_date)
