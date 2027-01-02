"""Thread lifecycle for Telegram and agent-analysis workers."""

from queue import Queue
from threading import Event, Thread


class WorkerLifecycleService:
    def startup(self, application):
        telegram_stop_event = Event()
        analysis_stop_event = Event()
        application.state.telegram_stop_event = telegram_stop_event
        application.state.telegram_thread = None
        application.state.email_stop_event = Event()
        application.state.email_thread = None
        application.state.report_stop_event = Event()
        application.state.report_thread = None
        application.state.agent_analysis_stop_event = analysis_stop_event
        application.state.agent_analysis_thread = None
        application.state.agent_analysis_queue = Queue()
        application.state.agent_analysis_queue_thread = None

    def start_telegram(self, application, target):
        stop_event = application.state.telegram_stop_event
        thread = application.state.telegram_thread
        if stop_event is None or stop_event.is_set():
            return
        if thread is not None and thread.is_alive():
            return
        thread = Thread(
            target=target,
            args=(stop_event,),
            name="nodex-telegram-bot",
            daemon=True,
        )
        application.state.telegram_thread = thread
        thread.start()

    def start_analysis(self, application, target):
        stop_event = application.state.agent_analysis_stop_event
        thread = application.state.agent_analysis_thread
        if stop_event is None or stop_event.is_set():
            return
        if thread is not None and thread.is_alive():
            return
        thread = Thread(
            target=target,
            args=(stop_event,),
            name="nodex-agent-analysis",
            daemon=True,
        )
        application.state.agent_analysis_thread = thread
        thread.start()

    def start_email(self, application, target):
        stop_event = application.state.email_stop_event
        thread = application.state.email_thread
        if stop_event is None or stop_event.is_set():
            return
        if thread is not None and thread.is_alive():
            return
        thread = Thread(
            target=target,
            args=(stop_event,),
            name="nodex-email-alerts",
            daemon=True,
        )
        application.state.email_thread = thread
        thread.start()

    def start_report(self, application, target):
        stop_event = application.state.report_stop_event
        thread = application.state.report_thread
        if stop_event is None or stop_event.is_set():
            return
        if thread is not None and thread.is_alive():
            return
        thread = Thread(
            target=target,
            args=(stop_event,),
            name="nodex-daily-report",
            daemon=True,
        )
        application.state.report_thread = thread
        thread.start()

    def start_analysis_queue(self, application, target):
        stop_event = application.state.agent_analysis_stop_event
        thread = application.state.agent_analysis_queue_thread
        if stop_event is None or stop_event.is_set():
            return
        if thread is not None and thread.is_alive():
            return
        thread = Thread(
            target=target,
            args=(stop_event,),
            name="nodex-agent-analysis-queue",
            daemon=True,
        )
        application.state.agent_analysis_queue_thread = thread
        thread.start()

    def shutdown(self, application):
        telegram_stop_event = application.state.telegram_stop_event
        analysis_stop_event = application.state.agent_analysis_stop_event
        email_stop_event = application.state.email_stop_event
        report_stop_event = application.state.report_stop_event
        if telegram_stop_event is not None:
            telegram_stop_event.set()
        if analysis_stop_event is not None:
            analysis_stop_event.set()
        if email_stop_event is not None:
            email_stop_event.set()
        if report_stop_event is not None:
            report_stop_event.set()
        telegram_thread = application.state.telegram_thread
        if telegram_thread is not None:
            telegram_thread.join(timeout=1)
        analysis_thread = application.state.agent_analysis_thread
        email_thread = application.state.email_thread
        report_thread = application.state.report_thread
        if analysis_thread is not None:
            analysis_thread.join(timeout=1)
        if email_thread is not None:
            email_thread.join(timeout=1)
        if report_thread is not None:
            report_thread.join(timeout=1)
        queue = application.state.agent_analysis_queue
        if queue is not None:
            queue.put(None)
        queue_thread = application.state.agent_analysis_queue_thread
        if queue_thread is not None:
            queue_thread.join(timeout=1)
        application.state.telegram_stop_event = None
        application.state.telegram_thread = None
        application.state.agent_analysis_stop_event = None
        application.state.agent_analysis_thread = None
        application.state.email_stop_event = None
        application.state.email_thread = None
        application.state.report_stop_event = None
        application.state.report_thread = None
        application.state.agent_analysis_queue_thread = None
