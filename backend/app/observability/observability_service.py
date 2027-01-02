"""In-memory NODEX health metrics and worker snapshot."""

from collections import deque
from datetime import datetime, timezone
from threading import Lock
import time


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

    def record_collection(self, duration_seconds, status=None, error=None):
        with self.lock:
            duration_ms = round(duration_seconds * 1000, 2)
            self.collection_duration_ms.append(duration_ms)
            if error:
                self.collection_failures += 1
                self.last_collection_error = str(error)
                self._event("collection", str(error), False)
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
                    self.last_collection_error = " | ".join(messages)
                    self._event("collection", self.last_collection_error, False)
                else:
                    self.collection_success += 1
                    self.last_collection_error = ""
                self.last_alert_count = len(status.get("alerts", [])) if status else 0

    def record_notification(self, channel, success, count=1, detail=""):
        channel = channel if channel in ("telegram", "email") else "email"
        with self.lock:
            if success:
                self.notification_success[channel] += count
            else:
                self.notification_failures[channel] += count
            self._event(
                "notification",
                detail or f"{channel} notification",
                success,
            )

    def record_llm_error(self, detail):
        with self.lock:
            self.llm_errors += 1
            self.last_llm_error = str(detail)
            self._event("llm", str(detail), False)

    def record_sendmail_error(self, detail):
        with self.lock:
            self.sendmail_errors += 1
            self.last_sendmail_error = str(detail)
            self._event("sendmail", str(detail), False)

    def record_agent_job(self, key, status):
        with self.lock:
            self._event("agent", f"{key}: {status}", status == "complete")

    def snapshot(self):
        now = time.monotonic()
        with self.lock:
            durations = list(self.collection_duration_ms)
            notification_total = {
                channel: (
                    self.notification_success[channel]
                    + self.notification_failures[channel]
                )
                for channel in ("telegram", "email")
            }
            notification_failure_rate = {
                channel: (
                    round(
                        self.notification_failures[channel]
                        / notification_total[channel] * 100,
                        2,
                    )
                    if notification_total[channel]
                    else 0.0
                )
                for channel in ("telegram", "email")
            }
            recent_events = list(self.recent_events)
            collection_success = self.collection_success
            collection_failures = self.collection_failures
            last_collection_error = self.last_collection_error
            llm_errors = self.llm_errors
            last_llm_error = self.last_llm_error
            sendmail_errors = self.sendmail_errors
            last_sendmail_error = self.last_sendmail_error
            notification_success = dict(self.notification_success)
            notification_failures = dict(self.notification_failures)
            last_alert_count = self.last_alert_count
        process_cpu = self.process.cpu_percent(None)
        memory = self.process.memory_info()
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
                "memory_mb": round(memory.rss / 1024 / 1024, 2),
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
