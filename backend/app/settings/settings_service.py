"""Runtime settings loading, persistence and provider/key selection."""

from contextlib import closing
import json
import os
from urllib.parse import urlsplit


PERSISTED_SETTING_NAMES = (
    "llm_base_url",
    "llm_provider",
    "llm_model",
    "llm_api_keys_by_provider",
    "llm_active_api_key_indexes",
    "telegram_bot_token",
    "telegram_admin_user_id",
    "email_recipient",
    "daily_report_enabled",
    "daily_report_time",
)
LEGACY_PERSISTED_SETTING_NAMES = (
    "llm_api_keys",
    "llm_active_api_key_index",
)


class SettingsService:
    def __init__(self, app_state, repository, providers, env_names):
        self.app_state = app_state
        self.repository = repository
        self.providers = providers
        self.env_names = env_names

    def provider_from_base_url(self, base_url):
        try:
            hostname = (urlsplit(base_url).hostname or "").lower()
        except ValueError:
            hostname = ""
        if hostname == "api.groq.com":
            return "groq"
        if hostname == "generativelanguage.googleapis.com":
            return "gemini"
        return None

    def configured_value(self, name):
        self.ensure_loaded()
        runtime_settings = self.app_state.runtime_settings
        if name == "llm_base_url" and "llm_provider" in runtime_settings:
            provider = runtime_settings["llm_provider"]
            if provider in self.providers:
                return self.providers[provider]["base_url"]
        if name == "llm_api_key" and "llm_api_keys" in runtime_settings:
            keys = runtime_settings["llm_api_keys"]
            return keys[0] if keys else ""
        if name in runtime_settings:
            return runtime_settings[name]
        return os.environ.get(self.env_names[name], "")

    def configured_llm_provider(self):
        self.ensure_loaded()
        runtime_settings = self.app_state.runtime_settings
        provider = runtime_settings.get("llm_provider")
        if provider in self.providers:
            return provider
        base_url = runtime_settings.get("llm_base_url") or os.environ.get(
            "LLM_BASE_URL",
            "",
        )
        return self.provider_from_base_url(base_url) or "gemini"

    def configured_llm_api_keys(self):
        self.ensure_loaded()
        runtime_settings = self.app_state.runtime_settings
        provider = self.configured_llm_provider()
        keys_by_provider = runtime_settings.get("llm_api_keys_by_provider")
        if isinstance(keys_by_provider, dict) and provider in keys_by_provider:
            keys = keys_by_provider[provider]
        elif "llm_api_keys" in runtime_settings:
            keys = runtime_settings["llm_api_keys"]
        elif "llm_api_key" in runtime_settings:
            keys = [runtime_settings["llm_api_key"]]
        else:
            keys = [os.environ.get("LLM_API_KEY", "")]
        return [
            key.strip()
            for key in keys
            if isinstance(key, str) and key.strip()
        ]

    def load_persisted(self):
        with closing(self.repository.connection()) as connection:
            rows = connection.execute(
                "SELECT name, value FROM runtime_settings"
            ).fetchall()
        stored = {row["name"]: row["value"] for row in rows}
        settings = {
            name: stored[name]
            for name in PERSISTED_SETTING_NAMES
            if name in stored
            and name not in (
                "llm_api_keys_by_provider",
                "llm_active_api_key_indexes",
            )
        }
        provider = settings.get("llm_provider")
        if provider not in self.providers:
            provider = self.provider_from_base_url(
                settings.get("llm_base_url", "")
            )
        if provider:
            settings["llm_provider"] = provider
            settings["llm_base_url"] = self.providers[provider]["base_url"]

        keys_by_provider = {}
        if "llm_api_keys_by_provider" in stored:
            keys_by_provider = json.loads(stored["llm_api_keys_by_provider"])
            if not isinstance(keys_by_provider, dict) or any(
                name not in self.providers
                or not isinstance(keys, list)
                or not all(isinstance(key, str) for key in keys)
                for name, keys in keys_by_provider.items()
            ):
                raise ValueError("Les clés LLM persistées sont invalides.")
        elif "llm_api_keys" in stored:
            legacy_keys = json.loads(stored["llm_api_keys"])
            if not isinstance(legacy_keys, list) or not all(
                isinstance(key, str) for key in legacy_keys
            ):
                raise ValueError("La liste persistée des clés LLM est invalide.")
            keys_by_provider[provider or "gemini"] = legacy_keys
        if keys_by_provider:
            settings["llm_api_keys_by_provider"] = keys_by_provider
            active_indexes = {}
            if "llm_active_api_key_indexes" in stored:
                active_indexes = json.loads(
                    stored["llm_active_api_key_indexes"]
                )
                if not isinstance(active_indexes, dict) or any(
                    name not in self.providers
                    or not isinstance(index, int)
                    or index < 0
                    for name, index in active_indexes.items()
                ):
                    raise ValueError(
                        "Les index de clés LLM persistés sont invalides."
                    )
            elif "llm_active_api_key_index" in stored:
                active_index = int(stored["llm_active_api_key_index"])
                if active_index < 0:
                    raise ValueError(
                        "L'index de clé LLM persisté est invalide."
                    )
                active_indexes[provider or "gemini"] = active_index
            settings["llm_active_api_key_indexes"] = active_indexes
            selected_keys = keys_by_provider.get(provider or "gemini", [])
            settings["llm_api_keys"] = selected_keys
            settings["llm_api_key"] = selected_keys[0] if selected_keys else ""
            settings["llm_active_api_key_index"] = active_indexes.get(
                provider or "gemini",
                0,
            )
        return settings

    def ensure_loaded(self):
        with self.app_state.runtime_settings_lock:
            if self.app_state.runtime_settings_loaded:
                return
            persisted = self.load_persisted()
            for name, value in persisted.items():
                self.app_state.runtime_settings.setdefault(name, value)
            self.app_state.runtime_settings_loaded = True

    def persist(self):
        settings = self.app_state.runtime_settings
        with closing(self.repository.connection()) as connection:
            with connection:
                for name in PERSISTED_SETTING_NAMES:
                    if name not in settings:
                        continue
                    value = settings[name]
                    if name in (
                        "llm_api_keys_by_provider",
                        "llm_active_api_key_indexes",
                    ):
                        value = json.dumps(value, ensure_ascii=False)
                    else:
                        value = str(value)
                    connection.execute(
                        """
                        INSERT INTO runtime_settings (name, value)
                        VALUES (?, ?)
                        ON CONFLICT(name) DO UPDATE SET value = excluded.value
                        """,
                        (name, value),
                    )
                connection.execute(
                    """
                    DELETE FROM runtime_settings
                    WHERE name IN (?, ?)
                    """,
                    LEGACY_PERSISTED_SETTING_NAMES,
                )

    def set_active_llm_api_key(self, index):
        provider = self.configured_llm_provider()
        with self.app_state.runtime_settings_lock:
            settings = self.app_state.runtime_settings
            keys_by_provider = settings.get("llm_api_keys_by_provider")
            if not isinstance(keys_by_provider, dict):
                keys_by_provider = {}
                settings["llm_api_keys_by_provider"] = keys_by_provider
            if provider not in keys_by_provider and "llm_api_keys" in settings:
                keys_by_provider[provider] = settings["llm_api_keys"]
            active_indexes = settings.get("llm_active_api_key_indexes")
            if not isinstance(active_indexes, dict):
                active_indexes = {}
                settings["llm_active_api_key_indexes"] = active_indexes
            active_indexes[provider] = index
            settings["llm_active_api_key_index"] = index
            self.persist()

    def active_llm_api_key_index(self, key_count):
        settings = self.app_state.runtime_settings
        provider = self.configured_llm_provider()
        active_indexes = settings.get("llm_active_api_key_indexes")
        index = (
            active_indexes.get(provider, 0)
            if isinstance(active_indexes, dict)
            else settings.get("llm_active_api_key_index", 0)
        )
        try:
            index = int(index)
        except (TypeError, ValueError):
            index = 0
        return index if 0 <= index < key_count else 0
