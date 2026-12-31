"""Compatibility facade for the split SQLite repositories."""

from .chat_memory_repository import ChatMemoryRepository
from .settings_repository import SettingsRepository


class HistoryService:
    def __init__(self, app_state, chat_limit=20, chat_message_length=4000):
        self.app_state = app_state
        self.chat_limit = chat_limit
        self.chat_message_length = chat_message_length
        self.chat_memory = ChatMemoryRepository(
            app_state=app_state,
            chat_limit=chat_limit,
            chat_message_length=chat_message_length,
        )
        self.settings = SettingsRepository()

    def chat_memory_path(self):
        return self.chat_memory.path()

    def runtime_settings_path(self):
        return self.settings.path()

    def chat_memory_connection(self):
        return self.chat_memory.connection()

    def runtime_settings_connection(self):
        return self.settings.connection()

    def get_chat_memory(self):
        return self.chat_memory.get()

    def save_chat_exchange(self, user_message, assistant_message):
        self.chat_memory.save_exchange(user_message, assistant_message)

    def clear_chat_memory(self):
        self.chat_memory.clear()
