"""Alertes déterministes et bornées à partir des entrées journald récentes."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re
import subprocess


JOURNAL_LOOKBACK = timedelta(hours=1)
SSH_FAILURE_WINDOW = timedelta(minutes=10)
SSH_FAILURE_THRESHOLD = 5
MAX_JOURNAL_LINES = 500
JOURNAL_TIMEOUT_SECONDS = 10
MAX_OTHER_ERROR_GROUPS = 10

_SSH_FAILED = re.compile(
    r"\bFailed\s+(?P<method>password|publickey|keyboard-interactive(?:/pam)?)"
    r"\s+for\s+(?:invalid user\s+)?(?P<user>\S+)"
    r"\s+from\s+(?P<source>\S+)",
    re.IGNORECASE,
)
_SSH_UNKNOWN_USER = re.compile(
    r"\bInvalid user\s+(?P<user>\S+)\s+from\s+(?P<source>\S+)",
    re.IGNORECASE,
)
_SSH_ACCEPTED = re.compile(
    r"\bAccepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)"
    r"\s+from\s+(?P<source>\S+)",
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
_NGINX_LIFECYCLE = re.compile(
    r"\b(?P<action>Starting|Started|Stopping|Stopped|Restarting|Restarted)"
    r"\s+nginx(?:\.service)?\b",
    re.IGNORECASE,
)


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
    ssh_failure_details = defaultdict(list)
    ssh_success_details = defaultdict(list)
    unknown_users = defaultdict(list)
    sudo_failures = []
    failed_services = defaultdict(list)
    nginx_lifecycle = defaultdict(list)
    nginx_starts = []
    other_errors = defaultdict(list)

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
        handled = is_ssh

        if is_ssh:
            failure = _SSH_FAILED.search(message)
            if failure:
                source = _normalize_source(failure.group("source"))
                ssh_failures[source].append(timestamp)
                ssh_failure_details[source].append(
                    {
                        "timestamp": timestamp.isoformat(),
                        "username": _safe_ssh_identity(failure.group("user")),
                    }
                )
            elif _SSH_PAM_FAILURE.search(message):
                remote = _REMOTE_HOST.search(message)
                if remote and remote.group("source") not in ("", "localhost"):
                    source = _normalize_source(remote.group("source"))
                    ssh_failures[source].append(timestamp)
                    ssh_failure_details[source].append(
                        {
                            "timestamp": timestamp.isoformat(),
                            "username": None,
                        }
                    )

            unknown_user = _SSH_UNKNOWN_USER.search(message)
            if unknown_user:
                key = (
                    unknown_user.group("user").casefold(),
                    _normalize_source(unknown_user.group("source")),
                )
                unknown_users[key].append(timestamp)

            accepted = _SSH_ACCEPTED.search(message)
            if accepted:
                source = _normalize_source(accepted.group("source"))
                ssh_successes[source].append(timestamp)
                ssh_success_details[source].append(
                    {
                        "timestamp": timestamp.isoformat(),
                        "username": _safe_ssh_identity(accepted.group("user")),
                    }
                )

        if is_sudo and _SUDO_FAILURE.search(message):
            sudo_failures.append(timestamp)
            handled = True

        if is_systemd and _SERVICE_FAILURE.search(message):
            service = _SERVICE_NAME.search(message)
            if service:
                failed_services[service.group(1)].append(timestamp)
                handled = True
            else:
                unit = entry.get("_SYSTEMD_UNIT")
                if isinstance(unit, str) and unit.endswith(".service"):
                    failed_services[unit].append(timestamp)
                    handled = True

        if is_systemd:
            nginx_action = _NGINX_LIFECYCLE.search(message)
            if nginx_action:
                action = nginx_action.group("action").casefold()
                nginx_lifecycle[action].append(timestamp)
                if action in ("started", "restarted"):
                    nginx_starts.append(timestamp)
                handled = True

        priority = _journal_priority(entry.get("PRIORITY"))
        if priority is not None and priority <= 3 and not handled:
            source = (
                entry.get("_SYSTEMD_UNIT")
                or entry.get("SYSLOG_IDENTIFIER")
                or entry.get("_COMM")
                or "system"
            )
            other_errors[str(source)].append(timestamp)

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
                    "Vérifier la politique d’authentification SSH et sécuriser les comptes.",
                    "ssh_bruteforce",
                    "ssh_diagnostics",
                )
            )

        successful_after_failures = [
            success
            for success in ssh_successes.get(source, [])
            if _failure_count_before(failures, success)
            >= SSH_FAILURE_THRESHOLD
        ]
        if successful_after_failures:
            alert = _alert(
                f"ssh-success-after-failures-{index}",
                "Connexion SSH après des échecs",
                "critical",
                max(successful_after_failures),
                len(successful_after_failures),
                "Connexion réussie après plusieurs échecs depuis [source masquée].",
                "Vérifier immédiatement la session et révoquer tout accès compromis.",
                "ssh_success_after_failures",
                "ssh_response",
            )
            alert["agent_context"] = {
                "source_ip": _validated_ip(source),
                "failed_attempts": sorted(
                    ssh_failure_details[source],
                    key=lambda item: item["timestamp"],
                )[-20:],
                "successful_logins": sorted(
                    (
                        detail
                        for detail in ssh_success_details[source]
                        if datetime.fromisoformat(detail["timestamp"])
                        in successful_after_failures
                    ),
                    key=lambda item: item["timestamp"],
                )[-10:],
            }
            alerts.append(alert)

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
                "ssh_unknown_user",
                "ssh_diagnostics",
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
                "sudo_failure",
                "sudo_diagnostics",
            )
        )

    for index, (service, timestamps) in enumerate(sorted(failed_services.items())):
        is_nginx = service.casefold() == "nginx.service"
        alerts.append(
            _alert(
                f"service-failure-{index}",
                "Échec du service nginx" if is_nginx else "Service en échec",
                "high",
                max(timestamps),
                len(timestamps),
                "Échec du service [nom masqué] signalé par systemd.",
                "Inspecter l’état et les journaux du service avant son rétablissement.",
                "nginx_failure" if is_nginx else "service_failure",
                "nginx_restart" if is_nginx else "error_diagnostics",
            )
        )

    start_window = _largest_recent_window(
        sorted(nginx_starts),
        threshold=3,
    )
    if start_window:
        alerts.append(
            _alert(
                "nginx-start-burst",
                "Démarrages répétés de nginx",
                "high",
                start_window[-1],
                len(start_window),
                "Au moins trois démarrages de nginx en dix minutes.",
                "Examiner les redémarrages et l’état du service nginx.",
                "nginx_start_burst",
                "error_diagnostics",
            )
        )

    lifecycle_labels = {
        "starting": "Démarrage de nginx",
        "started": "Démarrage de nginx",
        "stopping": "Arrêt de nginx",
        "stopped": "Arrêt de nginx",
        "restarting": "Redémarrage de nginx",
        "restarted": "Redémarrage de nginx",
    }
    for action, timestamps in sorted(nginx_lifecycle.items()):
        alerts.append(
            _alert(
                f"nginx-lifecycle-{action}",
                lifecycle_labels[action],
                "low",
                max(timestamps),
                len(timestamps),
                "Événement nginx signalé par systemd; détails masqués.",
                "Vérifier que le changement de service était attendu.",
                "nginx_lifecycle",
                (
                    "nginx_restart"
                    if action in ("stopping", "stopped")
                    else "error_diagnostics"
                ),
            )
        )

    for index, (_, timestamps) in enumerate(
        sorted(
            other_errors.items(),
            key=lambda item: (-len(item[1]), item[0]),
        )[:MAX_OTHER_ERROR_GROUPS]
    ):
        alerts.append(
            _alert(
                f"other-log-error-{index}",
                "Autre erreur système",
                "low",
                max(timestamps),
                len(timestamps),
                "Erreurs de journal groupées; détails masqués.",
                "Consulter les journaux du système et vérifier l’état du service.",
                "other_log_error",
                "error_diagnostics",
            )
        )

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    alerts.sort(
        key=lambda alert: (
            severity_order[alert["severity"]],
            -datetime.fromisoformat(alert["date"]).timestamp(),
            alert["id"],
        ),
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


def _safe_ssh_identity(value):
    cleaned = "".join(
        character for character in value[:128]
        if character.isprintable()
    )
    return cleaned or None


def _validated_ip(source):
    try:
        return str(ipaddress.ip_address(source))
    except ValueError:
        return None


def _largest_recent_window(timestamps, threshold=SSH_FAILURE_THRESHOLD):
    """Return the largest threshold-sized window from the last ten minutes."""
    start = 0
    largest = []
    for end, timestamp in enumerate(timestamps):
        while timestamp - timestamps[start] > SSH_FAILURE_WINDOW:
            start += 1
        if end - start + 1 >= threshold:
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


def _journal_priority(value):
    if isinstance(value, bool):
        return None
    try:
        priority = int(value)
    except (TypeError, ValueError):
        return None
    return priority if 0 <= priority <= 7 else None


def _alert(
    alert_id,
    title,
    severity,
    timestamp,
    count,
    evidence,
    recommendation,
    kind,
    action_type,
):
    priority = {
        "critical": "P1",
        "high": "P2",
        "medium": "P3",
        "low": "P4",
    }[severity]
    return {
        "id": alert_id,
        "title": title,
        "severity": severity,
        "priority": priority,
        "date": timestamp.isoformat(),
        "count": count,
        "evidence": evidence,
        "recommendation": recommendation,
        "kind": kind,
        "action_type": action_type,
    }
