"""In-memory NODEX health metrics and worker snapshot."""

from collections import deque
from datetime import datetime, timezone
from threading import Lock
import time
import re


class ObservabilityService:
    def __init__(self, app_state, process):
        self.app_state = app_state
        self.process = process
        self.lock = Lock()
        self.started_at = time.monotonic()
        self.collection_success = 0
        self.collection_failures = 0
        self.collection_duration_ms = deque(maxlen=100)
        self.last_collection_error = ""
        self.notification_success = {"telegram": 0, "email": 0}
        self.notification_failures = {"telegram": 0, "email": 0}
        self.last_notification_error = {"telegram": "", "email": ""}
        self.cpu_history = deque(maxlen=60480)
        self.memory_history = deque(maxlen=60480)
        self.range_events = deque(maxlen=20000)
        self.llm_errors = 0
        self.last_llm_error = ""
        self.sendmail_errors = 0
        self.last_sendmail_error = ""
        self.recent_events = deque(maxlen=50)
        self.last_alert_count = 0

    def _event(self, category, message, success=True):
        self.recent_events.appendleft({
            "date": datetime.now(timezone.utc).isoformat(),
            "category": category,
            "message": message,
            "success": success,
        })

    def _range_event(self, category, success, channel=""):
        self.range_events.append({
            "date": time.time(),
            "category": category,
            "channel": channel,
            "success": success,
        })

    @staticmethod
    def friendly_error(detail, category=""):
        text = str(detail or "").strip()
        if not text:
            return "Une erreur interne NODEX est survenue."
        text = text.split(" | ", 1)[0].strip()
        text = re.split(
            r"\n(?:The above exception|During handling|Caused by)",
            text,
            maxsplit=1,
            flags=re.IGNORECASE,
        )[0].strip()
        text = text.splitlines()[0].strip()
        text = re.sub(r"^\d{3}:\s*", "", text)
        text = re.sub(
            r"^(?:HTTPException|TelegramUnavailable|SubprocessError):\s*",
            "",
            text,
            flags=re.IGNORECASE,
        )
        lower = text.casefold()
        category = category.casefold()
        if category == "sendmail" or "sendmail" in lower:
            return "Sendmail est indisponible ou a refusé l’envoi."
        if "journalctl" in lower or "journal systemd" in lower:
            return "Le journal système est indisponible ou inaccessible."
        if "timed out" in lower or "timeout" in lower or "expired" in lower:
            return "La connexion a expiré."
        if "permission" in lower or "denied" in lower or "sudo" in lower:
            return "Permission refusée pour cette opération."
        if "quota" in lower or "rate limit" in lower or "429" in lower:
            return "Le fournisseur LLM a atteint sa limite de requêtes."
        if "sqlite" in lower or "database" in lower:
            return "La base SQLite est indisponible."
        if "telegram" in lower:
            return "L’API Telegram est indisponible."
        if "agent" in lower and "indisponible" in lower:
            return "L’agent NODEX est indisponible."
        if "no such file" in lower or "not found" in lower:
            return "Une commande système requise est indisponible."
        if "jsondecode" in lower or "expecting" in lower:
            return "La réponse du fournisseur est invalide."
        if "urlopen" in lower or "urlerror" in lower:
            return "Le service distant est indisponible."
        if text.startswith(
            (
                "L'",
                "La ",
                "Le ",
                "Les ",
                "Impossible ",
                "Erreur ",
                "Aucune ",
                "Attention ",
                "Échec ",
                "Connexion ",
                "Serveur ",
                "Fournisseur ",
                "E-mail ",
                "Sendmail ",
                "Telegram ",
                "Envoi ",
            )
        ):
            return text[:180]
        return "Une erreur interne NODEX est survenue."

    def record_collection(self, duration_seconds, status=None, error=None):
        with self.lock:
            duration_ms = round(duration_seconds * 1000, 2)
            self.collection_duration_ms.append(duration_ms)
            if error:
                self.collection_failures += 1
                friendly = self.friendly_error(error, "collection")
                self.last_collection_error = friendly
                self._event("collection", friendly, False)
                self._range_event("collection", False)
            else:
                alerts_error = status.get("alerts_error") if status else None
                report_errors = (
                    status.get("report", {}).get("errors", [])
                    if status
                    else []
                )
                messages = []
                if alerts_error:
                    messages.append(alerts_error)
                messages.extend(
                    error.get("message", "")
                    for error in report_errors
                    if isinstance(error, dict)
                )
                if messages:
                    self.collection_failures += 1
                    self.last_collection_error = self.friendly_error(
                        " | ".join(messages),
                        "collection",
                    )
                    self._event("collection", self.last_collection_error, False)
                    self._range_event("collection", False)
                else:
                    self.collection_success += 1
                    self.last_collection_error = ""
                    self._range_event("collection", True)
                self.last_alert_count = len(status.get("alerts", [])) if status else 0

    def record_notification(self, channel, success, count=1, detail=""):
        channel = channel if channel in ("telegram", "email") else "email"
        with self.lock:
            if success:
                self.notification_success[channel] += count
            else:
                self.notification_failures[channel] += count
            message = (
                detail
                if success and detail
                else self.friendly_error(
                    detail or f"{channel} notification",
                    channel,
                )
            )
            if not success:
                self.last_notification_error[channel] = message
            self._event("notification", message, success)
            self._range_event("notification", success, channel)

    def record_llm_error(self, detail):
        with self.lock:
            self.llm_errors += 1
            friendly = self.friendly_error(detail, "llm")
            self.last_llm_error = friendly
            self._event("llm", friendly, False)
            self._range_event("llm", False)

    def record_sendmail_error(self, detail):
        with self.lock:
            self.sendmail_errors += 1
            friendly = self.friendly_error(detail, "sendmail")
            self.last_sendmail_error = friendly
            self._event("sendmail", friendly, False)
            self._range_event("sendmail", False)

    def record_agent_job(self, key, status):
        with self.lock:
            self._event("agent", f"{key}: {status}", status == "complete")

    @staticmethod
    def _range_seconds(selected_range):
        return {
            "1h": 3600,
            "24h": 86400,
            "7j": 604800,
        }.get(selected_range, 3600)

    @staticmethod
    def _downsample(values, limit=30):
        if len(values) <= limit:
            return values
        step = len(values) / limit
        return [
            values[min(len(values) - 1, int(index * step))]
            for index in range(limit)
        ]

    def snapshot(self, selected_range="1h"):
        now = time.monotonic()
        cutoff = time.time() - self._range_seconds(selected_range)
        with self.lock:
            durations = list(self.collection_duration_ms)
            range_events = [
                event
                for event in self.range_events
                if event["date"] >= cutoff
            ]
            collection_success = sum(
                event["category"] == "collection" and event["success"]
                for event in range_events
            )
            collection_failures = sum(
                event["category"] == "collection" and not event["success"]
                for event in range_events
            )
            notification_success = {
                channel: sum(
                    event["category"] == "notification"
                    and event["channel"] == channel
                    and event["success"]
                    for event in range_events
                )
                for channel in ("telegram", "email")
            }
            notification_failures = {
                channel: sum(
                    event["category"] == "notification"
                    and event["channel"] == channel
                    and not event["success"]
                    for event in range_events
                )
                for channel in ("telegram", "email")
            }
            notification_failure_rate = {
                channel: (
                    round(
                        notification_failures[channel]
                        / (
                            notification_success[channel]
                            + notification_failures[channel]
                        ) * 100,
                        2,
                    )
                    if (
                        notification_success[channel]
                        + notification_failures[channel]
                    )
                    else 0.0
                )
                for channel in ("telegram", "email")
            }
            llm_errors = sum(
                event["category"] == "llm" and not event["success"]
                for event in range_events
            )
            sendmail_errors = sum(
                event["category"] == "sendmail" and not event["success"]
                for event in range_events
            )
            recent_events = list(self.recent_events)
            last_collection_error = self.last_collection_error
            last_llm_error = self.last_llm_error
            last_sendmail_error = self.last_sendmail_error
            last_alert_count = self.last_alert_count
        process_cpu = self.process.cpu_percent(None)
        memory = self.process.memory_info()
        memory_mb = round(memory.rss / 1024 / 1024, 2)
        now_timestamp = time.time()
        self.cpu_history.append((now_timestamp, round(process_cpu, 2)))
        self.memory_history.append((now_timestamp, memory_mb))
        cpu_history = self._downsample([
            value
            for date, value in self.cpu_history
            if date >= cutoff
        ])
        memory_history = self._downsample([
            value
            for date, value in self.memory_history
            if date >= cutoff
        ])
        workers = {}
        for name, thread_name, stop_name in (
            ("telegram", "telegram_thread", "telegram_stop_event"),
            ("email", "email_thread", "email_stop_event"),
            ("report", "report_thread", "report_stop_event"),
            ("agent_analysis", "agent_analysis_thread", "agent_analysis_stop_event"),
            ("agent_queue", "agent_analysis_queue_thread", "agent_analysis_stop_event"),
        ):
            thread = getattr(self.app_state, thread_name, None)
            stop_event = getattr(self.app_state, stop_name, None)
            workers[name] = {
                "running": bool(thread is not None and thread.is_alive()),
                "stopped": bool(stop_event is not None and stop_event.is_set()),
            }
        jobs = []
        analyses = getattr(self.app_state, "agent_analyses", {})
        for key, analysis in list(analyses.items())[-10:]:
            jobs.append({
                "key": key,
                "status": analysis.get("status"),
                "tools": analysis.get("tools_used", []),
                "date": key.rsplit("|", 1)[-1],
            })
        return {
            "backend": {
                "status": "online",
                "uptime_seconds": round(now - self.started_at, 2),
                "cpu_percent": process_cpu,
                "memory_mb": memory_mb,
                "cpu_history": cpu_history,
                "memory_history": memory_history,
            },
            "collection": {
                "success": collection_success,
                "failures": collection_failures,
                "last_duration_ms": durations[-1] if durations else None,
                "average_duration_ms": (
                    round(sum(durations) / len(durations), 2)
                    if durations
                    else None
                ),
                "last_error": last_collection_error,
            },
            "alerts": {
                "current_count": last_alert_count,
            },
            "notifications": {
                channel: {
                    "success": notification_success[channel],
                    "failures": notification_failures[channel],
                    "failure_rate_percent": notification_failure_rate[channel],
                    "last_error": self.last_notification_error[channel],
                }
                for channel in ("telegram", "email")
            },
            "workers": workers,
            "agent": {
                "jobs": list(reversed(jobs)),
                "attempts_last_hour": len(
                    getattr(self.app_state, "agent_analysis_attempts", [])
                ),
            },
            "llm": {
                "errors": llm_errors,
                "last_error": last_llm_error,
            },
            "sendmail": {
                "errors": sendmail_errors,
                "last_error": last_sendmail_error,
            },
            "recent_events": recent_events,
        }
