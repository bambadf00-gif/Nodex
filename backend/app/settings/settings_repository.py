"""SQLite runtime-settings repository."""

import os
import sqlite3


class SettingsRepository:
    def path(self):
        configured_path = os.environ.get("NODEX_SETTINGS_DB")
        if configured_path:
            return configured_path
        if os.name == "nt":
            state_directory = os.environ.get(
                "LOCALAPPDATA",
                os.path.expanduser("~"),
            )
        else:
            state_directory = os.environ.get(
                "XDG_STATE_HOME",
                os.path.join(os.path.expanduser("~"), ".local", "state"),
            )
        return os.path.join(state_directory, "nodex", "settings.sqlite3")

    def connection(self):
        path = self.path()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        connection = sqlite3.connect(path, timeout=5)
        connection.row_factory = sqlite3.Row
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                connection.close()
                raise
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS runtime_settings (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        return connection
