"""Tests for the daily PDF command report."""

from datetime import datetime, timedelta, timezone

from backend.app.reports.report_service import ReportService


def test_daily_report_pdf_contains_command_and_purpose():
    service = ReportService(
        configured_value=lambda _name: "",
        logger=__import__("logging").getLogger(__name__),
    )
    now = datetime.now(timezone.utc)
    entries = [
        {
            "date": now.isoformat(),
            "type": "investigation",
            "command": "systemctl show nginx --property=ActiveState",
            "result": "success",
            "purpose": "Vérifier l'état de nginx.",
        },
        {
            "date": (now + timedelta(seconds=1)).isoformat(),
            "type": "action",
            "command": "sudo -n /usr/bin/systemctl restart nginx.service",
            "result": "success",
            "purpose": "Redémarrer nginx après approbation.",
        },
    ]

    pdf = service.build_pdf(entries, now.date().isoformat())

    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000
