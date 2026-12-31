"""Compatibility facade for journal alert analysis."""

import subprocess

from .journal_alert_analyzer import (
    JournalUnavailable,
    MAX_JOURNAL_LINES,
    analyze_journal_entries,
    collect_log_alerts,
    read_recent_journal_entries,
)


__all__ = [
    "JournalUnavailable",
    "MAX_JOURNAL_LINES",
    "analyze_journal_entries",
    "collect_log_alerts",
    "read_recent_journal_entries",
]
