"""SQLite runtime-settings repository."""

import os
import sqlite3
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from contextlib import closing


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
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS command_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT NOT NULL,
                command_type TEXT NOT NULL,
                command TEXT NOT NULL,
                result TEXT NOT NULL,
                purpose TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_reports (
                report_date TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                pdf BLOB NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        return connection

    def user_count(self):
        with closing(self.connection()) as connection:
            return connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, email, password):
        salt = secrets.token_hex(16)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            120000,
        ).hex()
        with closing(self.connection()) as connection:
            connection.execute(
                """
                INSERT INTO users (email, password_hash, salt, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (email, password_hash, salt, datetime.now(timezone.utc).isoformat()),
            )
            connection.commit()

    def get_user(self, email):
        with closing(self.connection()) as connection:
            row = connection.execute(
                "SELECT id, email, password_hash, salt FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        if row is None:
            return None
        return dict(row)

    def verify_password(self, user, password):
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            user["salt"].encode("utf-8"),
            120000,
        ).hex()
        return hmac.compare_digest(candidate, user["password_hash"])

    def create_session(self, user_id):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=7)
        ).isoformat()
        with closing(self.connection()) as connection:
            connection.execute(
                """
                INSERT INTO sessions (token_hash, user_id, expires_at)
                VALUES (?, ?, ?)
                """,
                (token_hash, user_id, expires_at),
            )
            connection.commit()
        return token

    def valid_session(self, token):
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with closing(self.connection()) as connection:
            row = connection.execute(
                """
                SELECT expires_at FROM sessions WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
        if row is None:
            return False
        expires_at = datetime.fromisoformat(row["expires_at"])
        return expires_at > datetime.now(timezone.utc)

    def delete_session(self, token):
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with closing(self.connection()) as connection:
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (token_hash,),
            )
            connection.commit()

    def append_command_audit(self, entry):
        with closing(self.connection()) as connection:
            connection.execute(
                """
                INSERT INTO command_audit (
                    date, command_type, command, result, purpose
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    entry["date"],
                    entry["type"],
                    entry["command"],
                    entry["result"],
                    entry["purpose"],
                ),
            )
            connection.commit()

    def list_command_audit(self, limit=10000):
        with closing(self.connection()) as connection:
            rows = connection.execute(
                """
                SELECT date, command_type, command, result, purpose
                FROM command_audit
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "date": row["date"],
                "type": row["command_type"],
                "command": row["command"],
                "result": row["result"],
                "purpose": row["purpose"],
            }
            for row in reversed(rows)
        ]

    def append_daily_report(self, report_date, filename, pdf):
        with closing(self.connection()) as connection:
            connection.execute(
                """
                INSERT INTO daily_reports (
                    report_date, filename, pdf, created_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(report_date) DO UPDATE SET
                    filename = excluded.filename,
                    pdf = excluded.pdf,
                    created_at = excluded.created_at
                """,
                (
                    report_date,
                    filename,
                    sqlite3.Binary(pdf),
                    __import__("datetime").datetime.now(
                        __import__("datetime").timezone.utc
                    ).isoformat(),
                ),
            )
            connection.commit()

    def list_daily_reports(self):
        with closing(self.connection()) as connection:
            rows = connection.execute(
                """
                SELECT report_date, filename, created_at
                FROM daily_reports
                ORDER BY report_date DESC
                """
            ).fetchall()
        return [
            {
                "date": row["report_date"],
                "filename": row["filename"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def get_daily_report(self, report_date):
        with closing(self.connection()) as connection:
            row = connection.execute(
                """
                SELECT filename, pdf
                FROM daily_reports
                WHERE report_date = ?
                """,
                (report_date,),
            ).fetchone()
        if row is None:
            return None
        return {"filename": row["filename"], "pdf": bytes(row["pdf"])}

    def daily_report_exists(self, report_date):
        with closing(self.connection()) as connection:
            row = connection.execute(
                "SELECT 1 FROM daily_reports WHERE report_date = ?",
                (report_date,),
            ).fetchone()
        return row is not None
