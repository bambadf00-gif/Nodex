"""Pydantic request schemas for the NODEX HTTP API."""

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ActionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    proposal_id: str = Field(min_length=20, max_length=128)
    decision: Literal["approve", "reject"]


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=4000)
    alert_id: Optional[str] = Field(default=None, max_length=128)


class InvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(min_length=1, max_length=128)
    date: str = Field(min_length=1, max_length=64)


class TelegramAdminConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    admin_user_id: str = Field(pattern=r"^[1-9][0-9]{0,19}$")


class AuthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=8, max_length=128)


class RuntimeSettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    llm_provider: Optional[Literal["gemini", "groq"]] = None
    llm_model: Optional[str] = Field(default=None, max_length=200)
    llm_base_url: Optional[str] = Field(default=None, max_length=2048)
    llm_api_key: Optional[str] = Field(default=None, max_length=4096)
    llm_api_keys: Optional[list[str]] = None
    clear_llm_api_key: bool = False
    telegram_bot_token: Optional[str] = Field(default=None, max_length=4096)
    clear_telegram_bot_token: bool = False
    telegram_admin_user_id: Optional[str] = Field(
        default=None,
        pattern=r"^([1-9][0-9]{0,19})?$",
    )
    email_recipient: Optional[str] = Field(
        default=None,
        pattern=r"^([^@\s]+@[^@\s]+\.[^@\s]+)?$",
        max_length=320,
    )
    daily_report_enabled: Optional[bool] = None
    daily_report_time: Optional[str] = Field(
        default=None,
        pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$",
    )
