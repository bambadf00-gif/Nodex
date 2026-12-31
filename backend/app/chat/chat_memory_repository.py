"""SQLite chat-memory repository."""

from contextlib import closing
import os
import sqlite3


class ChatMemoryRepository:
    def __init__(self, app_state, chat_limit=200, chat_message_length=4000):
        self.app_state = app_state
        self.chat_limit = chat_limit
        self.chat_message_length = chat_message_length

    def path(self):
        configured_path = os.environ.get("NODEX_CHAT_MEMORY_DB")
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
        return os.path.join(state_directory, "nodex", "chat_memory.sqlite3")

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
            CREATE TABLE IF NOT EXISTS chat_memory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
                content TEXT NOT NULL
            )
            """
        )
        return connection

    def get(self):
        with self.app_state.chat_memory_lock:
            with closing(self.connection()) as connection:
                with connection:
                    rows = connection.execute(
                        "SELECT id, role, content FROM chat_memory ORDER BY id"
                    ).fetchall()
        return [
            {"id": row["id"], "role": row["role"], "text": row["content"]}
            for row in rows
        ]

    def save_exchange(self, user_message, assistant_message):
        with self.app_state.chat_memory_lock:
            with closing(self.connection()) as connection:
                with connection:
                    connection.executemany(
                        "INSERT INTO chat_memory (role, content) VALUES (?, ?)",
                        [
                            ("user", user_message[: self.chat_message_length]),
                            (
                                "assistant",
                                assistant_message[: self.chat_message_length],
                            ),
                        ],
                    )
                    connection.execute(
                        """
                        DELETE FROM chat_memory
                        WHERE id NOT IN (
                            SELECT id FROM chat_memory
                            ORDER BY id DESC
                            LIMIT ?
                        )
                        """,
                        (self.chat_limit,),
                    )

    def clear(self):
        with self.app_state.chat_memory_lock:
            with closing(self.connection()) as connection:
                with connection:
                    connection.execute("DELETE FROM chat_memory")
