"""Tests for local sendmail critical alert notifications."""

from backend.app.email.email_service import EmailService


def test_sendmail_sends_only_p1_p2_once():
    calls = []
    service = EmailService(
        configured_value=lambda name: "admin@example.com",
        logger=__import__("logging").getLogger(__name__),
        run_callback=lambda *args, **kwargs: calls.append((args, kwargs)),
    )
    alerts = [
        {
            "id": "p1-alert",
            "priority": "P1",
            "title": "Serveur indisponible",
            "evidence": "La boucle réseau est down.",
            "recommendation": "Vérifier le réseau.",
        },
        {
            "id": "p3-alert",
            "priority": "P3",
            "title": "Charge moyenne",
            "evidence": "Charge élevée.",
            "recommendation": "Surveiller.",
        },
    ]

    sent = service.send_priority_alerts(alerts, set())
    sent_again = service.send_priority_alerts(alerts, sent)

    assert sent == {"p1-alert"}
    assert sent_again == {"p1-alert"}
    assert len(calls) == 1
    assert calls[0][0][0] == ["sendmail", "-t"]
    assert "To: admin@example.com" in calls[0][1]["input"]
    assert "[NODEX P1]" in calls[0][1]["input"]
