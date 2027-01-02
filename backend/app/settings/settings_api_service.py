"""Runtime settings and Telegram configuration API orchestration."""

from urllib.parse import urlsplit

from fastapi import HTTPException


class SettingsApiService:
    def __init__(
        self,
        *,
        app_state,
        providers,
        configured_provider,
        configured_value,
        provider_from_base_url,
        configured_llm_api_keys,
        agent_is_configured,
        persist,
        safe_runtime_settings,
        start_telegram_worker,
    ):
        self.app_state = app_state
        self.providers = providers
        self.configured_provider = configured_provider
        self.configured_value = configured_value
        self.provider_from_base_url = provider_from_base_url
        self.configured_llm_api_keys = configured_llm_api_keys
        self.agent_is_configured = agent_is_configured
        self.persist = persist
        self.safe_runtime_settings = safe_runtime_settings
        self.start_telegram_worker = start_telegram_worker

    def telegram_config(self):
        settings = self.safe_runtime_settings()
        return {
            "bot_configured": settings["telegram_bot_token_configured"],
            "agent_configured": settings["agent_configured"],
            "admin_user_id": settings["telegram_admin_user_id"],
        }

    def summary(self):
        provider = self.configured_provider()
        api_key_count = len(self.configured_llm_api_keys())
        keys_by_provider = self.app_state.runtime_settings.get(
            "llm_api_keys_by_provider",
            {},
        )
        key_counts = {
            name: len(
                keys_by_provider.get(name, [])
                if isinstance(keys_by_provider, dict)
                else []
            )
            for name in self.providers
        }
        key_counts[provider] = api_key_count
        return {
            "llm_base_url": self.configured_value("llm_base_url"),
            "llm_provider": provider,
            "llm_models": {
                name: list(config["models"])
                for name, config in self.providers.items()
            },
            "llm_model": self.configured_value("llm_model"),
            "llm_api_key_configured": api_key_count > 0,
            "llm_api_key_count": api_key_count,
            "llm_api_key_counts": key_counts,
            "telegram_bot_token_configured": bool(
                self.configured_value("telegram_bot_token")
            ),
            "telegram_admin_user_id": self.configured_value(
                "telegram_admin_user_id"
            ),
            "email_recipient": self.configured_value("email_recipient"),
            "daily_report_enabled": self._daily_report_enabled(),
            "daily_report_time": self._daily_report_time(),
            "agent_configured": self.agent_is_configured(),
        }

    def save_telegram_config(self, request):
        self.app_state.telegram_admin_user_id = request.admin_user_id
        self.app_state.runtime_settings["telegram_admin_user_id"] = request.admin_user_id
        self.persist()
        self.app_state.telegram_notified_alerts = set()
        if self.configured_value("telegram_bot_token"):
            self.start_telegram_worker()
        return self.telegram_config()

    def update(self, request):
        settings = self.app_state.runtime_settings
        if request.llm_api_keys is not None and (
            len(request.llm_api_keys) > 10
            or any(len(key) > 4096 for key in request.llm_api_keys)
        ):
            raise HTTPException(
                status_code=422,
                detail=(
                    "La liste contient trop de clés ou une clé dépasse "
                    "4096 caractères."
                ),
            )
        current_provider = self.configured_provider()
        current_model = self.configured_value("llm_model")
        if (
            request.llm_provider is not None
            and request.llm_model is not None
            and request.llm_model.strip()
            not in self.providers[request.llm_provider]["models"]
            and not (
                request.llm_provider == current_provider
                and request.llm_model.strip() == current_model
            )
        ):
            raise HTTPException(
                status_code=422,
                detail="Le modèle sélectionné n'est pas proposé pour ce fournisseur.",
            )
        if request.llm_provider is not None:
            settings["llm_provider"] = request.llm_provider
            settings["llm_base_url"] = self.providers[
                request.llm_provider
            ]["base_url"]
        elif request.llm_base_url is not None:
            base_url = request.llm_base_url.strip()
            try:
                parsed = urlsplit(base_url) if base_url else None
            except ValueError:
                parsed = None
            if base_url and (
                parsed is None
                or parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "L'URL LLM doit être HTTP(S), sans identifiants "
                        "ni paramètres."
                    ),
                )
            settings["llm_base_url"] = base_url.rstrip("/")
            inferred_provider = self.provider_from_base_url(
                settings["llm_base_url"]
            )
            if inferred_provider:
                settings["llm_provider"] = inferred_provider
                settings["llm_base_url"] = self.providers[
                    inferred_provider
                ]["base_url"]
            else:
                settings.pop("llm_provider", None)
        provider = self.configured_provider()
        if request.llm_model is not None:
            settings["llm_model"] = request.llm_model.strip()
        elif (
            request.llm_provider is not None
            and request.llm_provider != current_provider
        ):
            settings["llm_model"] = self.providers[provider]["models"][0]
        keys_by_provider = settings.get("llm_api_keys_by_provider")
        if not isinstance(keys_by_provider, dict):
            keys_by_provider = {}
            legacy_keys = settings.get("llm_api_keys")
            if not isinstance(legacy_keys, list):
                legacy_key = settings.get("llm_api_key")
                legacy_keys = [legacy_key] if isinstance(legacy_key, str) else []
            if legacy_keys:
                keys_by_provider[provider] = legacy_keys
            settings["llm_api_keys_by_provider"] = keys_by_provider
        active_indexes = settings.get("llm_active_api_key_indexes")
        if not isinstance(active_indexes, dict):
            active_indexes = {}
            legacy_index = settings.get("llm_active_api_key_index", 0)
            try:
                active_indexes[provider] = max(0, int(legacy_index))
            except (TypeError, ValueError):
                active_indexes[provider] = 0
            settings["llm_active_api_key_indexes"] = active_indexes
        if request.clear_llm_api_key:
            keys_by_provider[provider] = []
            active_indexes[provider] = 0
        elif request.llm_api_keys is not None:
            api_keys = list(
                dict.fromkeys(
                    key.strip()
                    for key in request.llm_api_keys
                    if key.strip()
                )
            )
            if api_keys:
                keys_by_provider[provider] = api_keys
                active_indexes[provider] = 0
        elif request.llm_api_key and request.llm_api_key.strip():
            keys_by_provider[provider] = [request.llm_api_key.strip()]
            active_indexes[provider] = 0
        settings["llm_api_keys"] = keys_by_provider.get(provider, [])
        settings["llm_api_key"] = (
            settings["llm_api_keys"][0] if settings["llm_api_keys"] else ""
        )
        settings["llm_active_api_key_index"] = active_indexes.get(provider, 0)
        if request.clear_telegram_bot_token:
            settings["telegram_bot_token"] = ""
        elif request.telegram_bot_token and request.telegram_bot_token.strip():
            settings["telegram_bot_token"] = request.telegram_bot_token.strip()
        if request.telegram_admin_user_id is not None:
            settings["telegram_admin_user_id"] = request.telegram_admin_user_id
            self.app_state.telegram_admin_user_id = request.telegram_admin_user_id
            self.app_state.telegram_notified_alerts = set()
        if request.email_recipient is not None:
            settings["email_recipient"] = request.email_recipient.strip()
            self.app_state.email_notified_alerts = set()
        if request.daily_report_enabled is not None:
            settings["daily_report_enabled"] = request.daily_report_enabled
        if request.daily_report_time is not None:
            settings["daily_report_time"] = request.daily_report_time
        self.persist()
        if self.configured_value("telegram_bot_token"):
            self.start_telegram_worker()
        return self.safe_runtime_settings()

    def _daily_report_enabled(self):
        value = self.configured_value("daily_report_enabled")
        if value in ("", None):
            return True
        return value is True or str(value).lower() == "true"

    def _daily_report_time(self):
        value = self.configured_value("daily_report_time")
        return value or "23:59"
