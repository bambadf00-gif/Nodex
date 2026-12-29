"""Alertes déterministes et bornées à partir des entrées journald récentes."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import re
import subprocess


JOURNAL_LOOKBACK = timedelta(hours=1)
SSH_FAILURE_WINDOW = timedelta(minutes=10)
SSH_FAILURE_THRESHOLD = 5
MAX_JOURNAL_LINES = 500
JOURNAL_TIMEOUT_SECONDS = 10

_SSH_FAILED = re.compile(
    r"\bFailed\s+(?:password|publickey|keyboard-interactive(?:/pam)?)"
    r"\s+for\s+(?:invalid user\s+)?\S+\s+from\s+(?P<source>\S+)",
    re.IGNORECASE,
)
_SSH_UNKNOWN_USER = re.compile(
    r"\bInvalid user\s+(?P<user>\S+)\s+from\s+(?P<source>\S+)",
    re.IGNORECASE,
)
_SSH_ACCEPTED = re.compile(
    r"\bAccepted\s+\S+\s+for\s+\S+\s+from\s+(?P<source>\S+)",
    re.IGNORECASE,
)
_SSH_PAM_FAILURE = re.compile(
    r"\bauthentication failure\b", re.IGNORECASE
)
_SUDO_FAILURE = re.compile(
    r"\b(?:authentication failure|auth could not identify password|"
    r"incorrect password attempts?|not in the sudoers)\b",
    re.IGNORECASE,
)
_SERVICE_FAILURE = re.compile(
    r"\b(?:Failed to start|Failed with result|entered failed state|"
    r"Main process exited|Failed to activate)\b",
    re.IGNORECASE,
)
_SERVICE_NAME = re.compile(r"\b([A-Za-z0-9_.@:-]+\.service)\b")
_REMOTE_HOST = re.compile(r"\brhost=(?P<source>\S+)", re.IGNORECASE)


class JournalUnavailable(RuntimeError):
    """Raised when journald cannot be read within the configured bounds."""


def read_recent_journal_entries():
    """Read at most 500 journal entries from the last hour, without a shell."""
    try:
        result = subprocess.run(
            [
                "journalctl",
                "--since=1 hour ago",
                f"--lines={MAX_JOURNAL_LINES}",
                "--no-pager",
                "--output=json",
            ],
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=JOURNAL_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise JournalUnavailable("journalctl indisponible.") from error

    if result.returncode != 0:
        raise JournalUnavailable("journalctl indisponible.")

    entries = []
    for line in result.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries


def collect_log_alerts(now=None):
    """Return sanitized alerts parsed from the recent system journal."""
    return analyze_journal_entries(read_recent_journal_entries(), now=now)


def analyze_journal_entries(entries, now=None):
    """Build deterministic security and service alerts from journal records."""
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    current_time = current_time.astimezone(timezone.utc)
    cutoff = current_time - JOURNAL_LOOKBACK

    ssh_failures = defaultdict(list)
    ssh_successes = defaultdict(list)
    unknown_users = defaultdict(list)
    sudo_failures = []
    failed_services = defaultdict(list)

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        timestamp = _entry_timestamp(entry)
        if timestamp is None or timestamp < cutoff or timestamp > current_time:
            continue
        message = entry.get("MESSAGE")
        if not isinstance(message, str):
            continue

        comm = str(entry.get("_COMM", "")).casefold()
        identifier = str(entry.get("SYSLOG_IDENTIFIER", "")).casefold()
        is_ssh = comm.startswith("sshd") or identifier.startswith("sshd")
        is_sudo = comm == "sudo" or identifier == "sudo"
        is_systemd = (
            comm == "systemd"
            or identifier == "systemd"
            or entry.get("_PID") == "1"
        )

        if is_ssh:
            failure = _SSH_FAILED.search(message)
            if failure:
                ssh_failures[_normalize_source(failure.group("source"))].append(
                    timestamp
                )
            elif _SSH_PAM_FAILURE.search(message):
                remote = _REMOTE_HOST.search(message)
                if remote and remote.group("source") not in ("", "localhost"):
                    ssh_failures[
                        _normalize_source(remote.group("source"))
                    ].append(timestamp)

            unknown_user = _SSH_UNKNOWN_USER.search(message)
            if unknown_user:
                key = (
                    unknown_user.group("user").casefold(),
                    _normalize_source(unknown_user.group("source")),
                )
                unknown_users[key].append(timestamp)

            accepted = _SSH_ACCEPTED.search(message)
            if accepted:
                ssh_successes[
                    _normalize_source(accepted.group("source"))
                ].append(timestamp)

        if is_sudo and _SUDO_FAILURE.search(message):
            sudo_failures.append(timestamp)

        if is_systemd and _SERVICE_FAILURE.search(message):
            service = _SERVICE_NAME.search(message)
            if service:
                failed_services[service.group(1)].append(timestamp)
            else:
                unit = entry.get("_SYSTEMD_UNIT")
                if isinstance(unit, str) and unit.endswith(".service"):
                    failed_services[unit].append(timestamp)

    alerts = []
    for index, (source, failures) in enumerate(sorted(ssh_failures.items())):
        failures.sort()
        qualifying_window = _largest_recent_window(failures)
        if qualifying_window:
            alerts.append(
                _alert(
                    f"ssh-failures-{index}",
                    "Échecs SSH répétés",
                    "high",
                    qualifying_window[-1],
                    len(qualifying_window),
                    "Échecs SSH depuis [source masquée] dans une fenêtre de 10 minutes.",
                    "Vérifier l’origine des tentatives et limiter l’accès SSH si nécessaire.",
                )
            )

        successful_after_failures = [
            success
            for success in ssh_successes.get(source, [])
            if _failure_count_before(failures, success)
            >= SSH_FAILURE_THRESHOLD
        ]
        if successful_after_failures:
            alerts.append(
                _alert(
                    f"ssh-success-after-failures-{index}",
                    "Connexion SSH après des échecs",
                    "critical",
                    max(successful_after_failures),
                    len(successful_after_failures),
                    "Connexion réussie après plusieurs échecs depuis [source masquée].",
                    "Vérifier immédiatement la session et révoquer tout accès compromis.",
                )
            )

    for index, ((_, _), timestamps) in enumerate(sorted(unknown_users.items())):
        alerts.append(
            _alert(
                f"ssh-unknown-user-{index}",
                "Utilisateur SSH inconnu",
                "medium",
                max(timestamps),
                len(timestamps),
                "Tentative SSH avec [compte masqué] depuis [source masquée].",
                "Vérifier les comptes autorisés et l’exposition du service SSH.",
            )
        )

    if sudo_failures:
        alerts.append(
            _alert(
                "sudo-failures",
                "Échec d’authentification sudo",
                "medium",
                max(sudo_failures),
                len(sudo_failures),
                "Échec d’authentification sudo; identité [masquée].",
                "Vérifier l’activité et les droits sudo du compte concerné.",
            )
        )

    for index, (service, timestamps) in enumerate(sorted(failed_services.items())):
        alerts.append(
            _alert(
                f"service-failure-{index}",
                "Service en échec",
                "high",
                max(timestamps),
                len(timestamps),
                "Échec du service [nom masqué] signalé par systemd.",
                "Inspecter l’état et les journaux du service avant son rétablissement.",
            )
        )

    severity_order = {"critical": 0, "high": 1, "medium": 2}
    alerts.sort(
        key=lambda alert: (
            severity_order[alert["severity"]],
            alert["date"],
            alert["id"],
        ),
        reverse=False,
    )
    return alerts


def _entry_timestamp(entry):
    """Parse journald's microsecond timestamp or an ISO timestamp in fixtures."""
    raw_timestamp = entry.get("__REALTIME_TIMESTAMP")
    if raw_timestamp is not None:
        try:
            return datetime.fromtimestamp(
                int(raw_timestamp) / 1_000_000,
                tz=timezone.utc,
            )
        except (OverflowError, TypeError, ValueError):
            return None

    raw_timestamp = entry.get("timestamp")
    if not isinstance(raw_timestamp, str):
        return None
    try:
        timestamp = datetime.fromisoformat(raw_timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _normalize_source(source):
    return source.strip().strip("[]").rstrip(".,;").casefold()


def _largest_recent_window(timestamps):
    """Return the largest 10-minute failure window, if the threshold is met."""
    start = 0
    largest = []
    for end, timestamp in enumerate(timestamps):
        while timestamp - timestamps[start] > SSH_FAILURE_WINDOW:
            start += 1
        if end - start + 1 >= SSH_FAILURE_THRESHOLD:
            window = timestamps[start : end + 1]
            if len(window) >= len(largest):
                largest = window
    return largest


def _failure_count_before(failures, timestamp):
    return sum(
        failure < timestamp
        and timestamp - failure <= SSH_FAILURE_WINDOW
        for failure in failures
    )


def _alert(alert_id, title, severity, timestamp, count, evidence, recommendation):
    return {
        "id": alert_id,
        "title": title,
        "severity": severity,
        "date": timestamp.isoformat(),
        "count": count,
        "evidence": evidence,
        "recommendation": recommendation,
    }
