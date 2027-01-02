"""Send critical NODEX alerts through the local sendmail command."""

import subprocess


class EmailService:
    def __init__(self, configured_value, logger, run_callback=None):
        self.configured_value = configured_value
        self.logger = logger
        self.run_callback = run_callback or subprocess.run

    def send_priority_alerts(self, alerts, already_sent):
        recipient = self.configured_value("email_recipient")
        if not recipient:
            return set(already_sent)
        active_ids = {
            alert["id"]
            for alert in alerts
            if alert.get("priority") in ("P1", "P2")
        }
        updated = set(already_sent)
        for alert in alerts:
            alert_id = alert.get("id")
            if (
                alert.get("priority") not in ("P1", "P2")
                or alert_id in updated
            ):
                continue
            subject = f"[NODEX {alert['priority']}] {alert['title']}"
            body = (
                f"Priorité : {alert['priority']}\n"
                f"Titre : {alert['title']}\n"
                f"Constat : {alert['evidence']}\n"
                f"Recommandation : {alert['recommendation']}\n"
            )
            if isinstance(alert.get("action"), dict):
                body += f"Action autorisée : {alert['action']['command']}\n"
            message = (
                f"To: {recipient}\n"
                f"Subject: {subject}\n"
                "Content-Type: text/plain; charset=UTF-8\n"
                "Content-Transfer-Encoding: 8bit\n\n"
                f"{body}"
            )
            self.run_callback(
                ["sendmail", "-t"],
                input=message,
                text=True,
                check=True,
                capture_output=True,
            )
            updated.add(alert_id)
        return updated.intersection(active_ids)

    def worker(
        self,
        stop_event,
        status_callback,
        already_sent_callback,
        save_sent_callback,
    ):
        next_status_check = 0.0
        while not stop_event.is_set():
            if not self.configured_value("email_recipient"):
                stop_event.wait(5)
                continue
            try:
                if next_status_check <= 0:
                    status = status_callback()
                    app_notified = self.send_priority_alerts(
                        status["alerts"],
                        already_sent_callback(),
                    )
                    save_sent_callback(app_notified)
                    self.logger.info(
                        "Vérification des alertes e-mail terminée (%s).",
                        len(app_notified),
                    )
                    next_status_check = 10.0
                stop_event.wait(1)
                next_status_check -= 1
            except (OSError, subprocess.SubprocessError):
                self.logger.exception(
                    "L’envoi d’une alerte e-mail via sendmail a échoué."
                )
                stop_event.wait(5)
