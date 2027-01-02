"""Build a daily PDF report from the command audit history."""

from datetime import datetime
from io import BytesIO
import subprocess
import sqlite3

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table

from backend.app.telegram.telegram_service import TelegramUnavailable


class ReportService:
    def __init__(self, configured_value, logger):
        self.configured_value = configured_value
        self.logger = logger

    @staticmethod
    def _purpose(command):
        text = command.lower()
        if "systemctl" in text:
            return "Vérifier l'état d'un service systemd."
        if "journalctl" in text:
            return "Lire les journaux liés à une alerte."
        if "ss " in text:
            return "Vérifier les ports et connexions réseau."
        if "last " in text:
            return "Vérifier les connexions récentes."
        if "networkctl" in text:
            return "Reconfigurer ou vérifier une interface réseau."
        if "resolvectl" in text:
            return "Actualiser le cache DNS."
        if "dhclient" in text:
            return "Renouveler une adresse DHCP."
        if "nginx" in text:
            return "Redémarrer nginx après approbation humaine."
        if "ssh" in text or "firewall" in text:
            return "Appliquer une action SSH/pare-feu approuvée."
        return "Diagnostic ou action approuvée."

    def build_pdf(self, entries, report_date):
        buffer = BytesIO()
        document = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=15 * mm,
            leftMargin=15 * mm,
            topMargin=15 * mm,
            bottomMargin=15 * mm,
            title=f"Rapport NODEX du {report_date}",
        )
        styles = getSampleStyleSheet()
        story = [
            Paragraph("Rapport quotidien NODEX", styles["Title"]),
            Paragraph(f"Période : {report_date} (heure locale du serveur)", styles["Normal"]),
            Spacer(1, 8 * mm),
        ]
        actions = [entry for entry in entries if entry.get("type") == "action"]
        investigations = [
            entry for entry in entries if entry.get("type") == "investigation"
        ]
        successful = sum(entry.get("result") == "success" for entry in entries)
        failed = sum(entry.get("result") != "success" for entry in entries)
        story.append(Paragraph(
            f"<b>Résumé :</b> {len(entries)} commande(s), dont "
            f"{len(actions)} action(s) approuvée(s) et "
            f"{len(investigations)} commande(s) d'enquête. "
            f"{successful} succès, {failed} échec(s).",
            styles["Normal"],
        ))
        story.append(Spacer(1, 8 * mm))
        if not entries:
            story.append(Paragraph(
                "Aucune commande n'a été exécutée pendant cette période.",
                styles["Normal"],
            ))
        else:
            rows = [["Heure", "Type", "Commande", "Pourquoi", "Résultat"]]
            for entry in entries:
                date = entry.get("date", "")
                try:
                    local = datetime.fromisoformat(date).astimezone().strftime("%H:%M")
                except ValueError:
                    local = date[:5]
                command = entry.get("command", "")
                purpose = entry.get("purpose") or self._purpose(command)
                rows.append([
                    local,
                    "Action" if entry.get("type") == "action" else "Enquête",
                    command,
                    purpose,
                    entry.get("result", "unknown"),
                ])
            story.append(Table(rows, repeatRows=1, colWidths=[18 * mm, 20 * mm, 55 * mm, 55 * mm, 25 * mm]))
        document.build(story)
        return buffer.getvalue()

    def daily_entries(self, entries, report_date):
        selected = []
        for entry in entries:
            try:
                entry_date = datetime.fromisoformat(entry["date"]).astimezone().date()
            except (KeyError, TypeError, ValueError):
                continue
            if entry_date == report_date:
                selected.append(entry)
        return sorted(selected, key=lambda entry: entry.get("date", ""))

    def worker(
        self,
        stop_event,
        audit_callback,
        email_callback,
        telegram_callback,
        save_report_callback,
        report_exists_callback,
        enabled_callback,
        time_callback,
    ):
        last_report_date = None
        while not stop_event.is_set():
            now = datetime.now().astimezone()
            today = now.date()
            enabled = enabled_callback()
            if isinstance(enabled, str):
                enabled = enabled.lower() == "true"
            schedule = time_callback() or "23:59"
            hour, minute = (int(value) for value in schedule.split(":"))
            if (
                enabled
                and now.hour == hour
                and now.minute == minute
                and last_report_date != today
                and not report_exists_callback(today.isoformat())
            ):
                try:
                    entries = self.daily_entries(audit_callback(), today)
                except (OSError, sqlite3.Error):
                    self.logger.exception(
                        "Impossible de lire le journal des commandes."
                    )
                    stop_event.wait(5)
                    continue
                pdf = self.build_pdf(entries, today.isoformat())
                filename = f"nodex-rapport-{today.isoformat()}.pdf"
                save_report_callback(today.isoformat(), filename, pdf)
                summary = (
                    f"Rapport NODEX du {today.isoformat()} : "
                    f"{len(entries)} commande(s) exécutée(s)."
                )
                try:
                    email_callback(pdf, filename, summary)
                except (OSError, subprocess.SubprocessError, TelegramUnavailable):
                    self.logger.exception(
                        "L'envoi du rapport quotidien par e-mail a échoué."
                    )
                try:
                    telegram_callback(pdf, filename, summary)
                except (OSError, subprocess.SubprocessError, TelegramUnavailable):
                    self.logger.exception(
                        "L'envoi du rapport quotidien par Telegram a échoué."
                    )
                last_report_date = today
                self.logger.info("Rapport quotidien PDF généré et envoyé.")
            stop_event.wait(1)
