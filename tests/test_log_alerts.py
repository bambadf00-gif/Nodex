"""Tests simulés des alertes de journal sans dépendance à Linux."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from backend.app.alerts import log_alerts


NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def _entry(seconds_ago, message, comm, **fields):
    return {
        "timestamp": (NOW - timedelta(seconds=seconds_ago)).isoformat(),
        "_COMM": comm,
        "MESSAGE": message,
        **fields,
    }


def test_repeated_ssh_failures_and_success_from_same_source_are_alerted():
    """Cinq échecs en dix minutes puis un succès du même hôte sont signalés."""
    entries = [
        _entry(
            seconds_ago,
            "Failed password for admin from 203.0.113.8 port 22 ssh2",
            "sshd",
        )
        for seconds_ago in (540, 480, 420, 360, 300)
    ]
    entries.append(
        _entry(
            240,
            "Accepted publickey for admin from 203.0.113.8 port 22 ssh2",
            "sshd",
        )
    )

    alerts = log_alerts.analyze_journal_entries(entries, now=NOW)

    assert [alert["severity"] for alert in alerts] == ["critical", "high"]
    critical, repeated = alerts
    assert [alert["priority"] for alert in alerts] == ["P1", "P2"]
    assert critical["title"] == "Connexion SSH après des échecs"
    assert critical["count"] == 1
    assert critical["agent_context"] == {
        "source_ip": "203.0.113.8",
        "failed_attempts": [
            {
                "timestamp": (NOW - timedelta(seconds=seconds_ago)).isoformat(),
                "username": "admin",
            }
            for seconds_ago in (540, 480, 420, 360, 300)
        ],
        "successful_logins": [
            {
                "timestamp": (NOW - timedelta(seconds=240)).isoformat(),
                "username": "admin",
            }
        ],
    }
    assert repeated["title"] == "Échecs SSH répétés"
    assert repeated["count"] == 5
    assert "Failed password" not in json.dumps(alerts, ensure_ascii=False)
    assert all(alert["recommendation"] for alert in alerts)


def test_ssh_success_from_another_source_does_not_escalate():
    """Une connexion d'une autre source ne déclenche pas l'alerte critique."""
    entries = [
        _entry(
            seconds_ago,
            "Failed password for admin from 203.0.113.8 port 22 ssh2",
            "sshd",
        )
        for seconds_ago in (540, 480, 420, 360, 300)
    ]
    entries.append(
        _entry(
            240,
            "Accepted password for admin from 198.51.100.4 port 22 ssh2",
            "sshd",
        )
    )

    alerts = log_alerts.analyze_journal_entries(entries, now=NOW)

    assert [alert["severity"] for alert in alerts] == ["high"]


def test_ssh_failures_spread_beyond_ten_minutes_do_not_alert():
    """Les échecs hors de la fenêtre glissante de dix minutes sont exclus."""
    entries = [
        _entry(
            seconds_ago,
            "Failed password for admin from 203.0.113.8 port 22 ssh2",
            "sshd",
        )
        for seconds_ago in (1000, 850, 700, 550, 350)
    ]
    entries.append(
        _entry(
            300,
            "Accepted publickey for admin from 203.0.113.8 port 22 ssh2",
            "sshd",
        )
    )

    assert log_alerts.analyze_journal_entries(entries, now=NOW) == []


def test_unknown_ssh_user_sudo_failure_and_failed_service_are_masked():
    """Les règles moyennes et service masquent les preuves sensibles."""
    entries = [
        _entry(
            300,
            "Invalid user secret-user from 203.0.113.44 port 22",
            "sshd",
        ),
        _entry(
            180,
            "pam_unix(sudo:auth): authentication failure; user=private-user",
            "sudo",
        ),
        _entry(
            60,
            "Failed to start private-api.service - Private API",
            "systemd",
            _PID="1",
        ),
    ]

    alerts = log_alerts.analyze_journal_entries(entries, now=NOW)

    assert [(alert["title"], alert["severity"]) for alert in alerts] == [
        ("Service en échec", "high"),
        ("Échec d’authentification sudo", "medium"),
        ("Utilisateur SSH inconnu", "medium"),
    ]
    serialized = json.dumps(alerts, ensure_ascii=False)
    assert "secret-user" not in serialized
    assert "private-user" not in serialized
    assert "203.0.113.44" not in serialized
    assert "private-api.service" not in serialized
    assert all(alert["date"] and alert["count"] == 1 for alert in alerts)
    assert all("masqué" in alert["evidence"] for alert in alerts)
    assert all(alert["recommendation"] for alert in alerts)


def test_entries_outside_last_hour_or_after_now_are_ignored():
    """L'analyse n'émet aucune alerte hors de la fenêtre d'une heure."""
    entries = [
        _entry(
            3601,
            "Failed to start old.service - Old service",
            "systemd",
            _PID="1",
        ),
        _entry(
            -1,
            "Failed to start future.service - Future service",
            "systemd",
            _PID="1",
        ),
    ]

    assert log_alerts.analyze_journal_entries(entries, now=NOW) == []


def test_nginx_lifecycle_is_p4_and_three_starts_escalate_to_p2():
    """Les actions nginx sont P4; trois démarrages en dix minutes passent P2."""
    entries = [
        _entry(
            seconds_ago,
            "Started nginx.service - The nginx HTTP server",
            "systemd",
            _PID="1",
            PRIORITY="6",
        )
        for seconds_ago in (540, 300, 60)
    ]
    entries.append(
        _entry(
            30,
            "Stopping nginx.service - The nginx HTTP server",
            "systemd",
            _PID="1",
            PRIORITY="6",
        )
    )

    alerts = log_alerts.analyze_journal_entries(entries, now=NOW)

    assert [(alert["title"], alert["priority"]) for alert in alerts] == [
        ("Démarrages répétés de nginx", "P2"),
        ("Arrêt de nginx", "P4"),
        ("Démarrage de nginx", "P4"),
    ]
    assert next(
        alert for alert in alerts if alert["title"] == "Arrêt de nginx"
    )["action_type"] == "nginx_restart"
    burst = alerts[0]
    assert burst["count"] == 3
    assert burst["action_type"] == "error_diagnostics"


def test_other_journal_errors_are_masked_grouped_and_limited_to_ten():
    """Les erreurs restantes sont groupées par source et plafonnées à dix."""
    entries = [
        _entry(
            index * 10,
            f"Private message {index}",
            "worker",
            SYSLOG_IDENTIFIER=f"worker-{index}",
            PRIORITY="3",
        )
        for index in range(11)
    ]
    entries.extend(
        [
            _entry(
                5,
                "Another private message",
                "worker",
                SYSLOG_IDENTIFIER="worker-0",
                PRIORITY="3",
            ),
        ]
    )

    alerts = log_alerts.analyze_journal_entries(entries, now=NOW)

    assert len(alerts) == 10
    assert all(alert["priority"] == "P4" for alert in alerts)
    assert sorted(alert["count"] for alert in alerts) == [1] * 9 + [2]
    assert all(
        "Private message" not in json.dumps(alert, ensure_ascii=False)
        and "worker-" not in json.dumps(alert, ensure_ascii=False)
        for alert in alerts
    )


def test_failed_nginx_service_is_p2_with_restart_action_type():
    """Un échec nginx identifié dans systemd reçoit P2 et l'action dédiée."""
    entries = [
        _entry(
            30,
            "Failed to start nginx.service - Private service details",
            "systemd",
            _PID="1",
            PRIORITY="3",
        )
    ]

    alerts = log_alerts.analyze_journal_entries(entries, now=NOW)

    assert len(alerts) == 1
    assert alerts[0]["priority"] == "P2"
    assert alerts[0]["kind"] == "nginx_failure"
    assert alerts[0]["action_type"] == "nginx_restart"
    assert "nginx.service" not in json.dumps(alerts, ensure_ascii=False)


def test_journal_command_is_fixed_unprivileged_and_line_bounded(monkeypatch):
    """journalctl est appelé sans shell ni sudo avec une limite de lignes."""
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout='{"MESSAGE":"journal entry"}\ninvalid json\n',
        )

    monkeypatch.setattr(log_alerts.subprocess, "run", fake_run)

    entries = log_alerts.read_recent_journal_entries()

    args, kwargs = calls[0]
    assert "--since=1 hour ago" in args
    assert f"--lines={log_alerts.MAX_JOURNAL_LINES}" in args
    assert "--output=json" in args
    assert "sudo" not in args
    assert kwargs["shell"] is False
    assert kwargs["timeout"] <= 10
    assert entries == [{"MESSAGE": "journal entry"}]
