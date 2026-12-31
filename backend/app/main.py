"""FastAPI entry point for NODEX."""

from contextlib import asynccontextmanager
import os
from queue import Queue
from threading import Lock
from collections.abc import AsyncIterator

from fastapi import FastAPI

from backend.app.api.routes import router as api_router
from backend.app import compat


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    compat._ensure_runtime_settings_loaded()
    compat._worker_lifecycle_service().startup(compat.app)
    compat._start_agent_analysis_worker()
    compat._start_agent_analysis_queue_worker()
    if os.environ.get("NODEX_TELEGRAM_BOT_TOKEN"):
        compat._start_telegram_worker()
    try:
        yield
    finally:
        compat._worker_lifecycle_service().shutdown(compat.app)


app = FastAPI(
    title="NODEX Backend",
    version="0.1.0",
    lifespan=lifespan,
)
app.include_router(api_router)
app.state.history_lock = Lock()
app.state.history = {"reports": [], "incidents": []}
app.state.action_lock = Lock()
app.state.pending_action = None
app.state.action_in_progress = False
app.state.suppressed_nginx_state = None
app.state.action_history = []
app.state.pending_actions = {}
app.state.telegram_admin_user_id = ""
app.state.telegram_notified_alerts = set()
app.state.telegram_stop_event = None
app.state.telegram_thread = None
app.state.runtime_settings = {}
app.state.runtime_settings_loaded = False
app.state.runtime_settings_lock = Lock()
app.state.chat_memory_lock = Lock()
app.state.agent_analysis_lock = Lock()
app.state.agent_analyses = {}
app.state.agent_analysis_attempts = []
app.state.agent_analysis_stop_event = None
app.state.agent_analysis_thread = None
app.state.agent_analysis_queue = Queue()
app.state.agent_analysis_queue_thread = None
