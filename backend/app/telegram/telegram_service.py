"""Telegram transport, commands, notifications and worker loop."""

from urllib.error import HTTPError, URLError
import json
from uuid import uuid4
import sqlite3
import subprocess
import time

from fastapi import HTTPException
from urllib.request import Request


class TelegramUnavailable(RuntimeError):
    """Raised when the Telegram Bot API cannot be reached."""


class TelegramService:
    def __init__(
        self,
        *,
        configured_value,
        urlopen,
        logger,
        call_callback=None,
        send_message_callback=None,
        send_alerts_callback=None,
        process_update_callback=None,
        get_server_status_callback=None,
        notify_callback=None,
        clear_memory_callback=None,
        get_memory_callback=None,
        call_chat_callback=None,
        chat_context_callback=None,
        save_exchange_callback=None,
        decide_action_callback=None,
        action_decision_factory=None,
    ):
        self.configured_value = configured_value
        self.urlopen = urlopen
        self.logger = logger
        self.call_callback = call_callback or self.call
        self.send_message_callback = send_message_callback
        self.send_alerts_callback = send_alerts_callback
        self.process_update_callback = process_update_callback
        self.get_server_status_callback = get_server_status_callback
        self.notify_callback = notify_callback
        self.clear_memory_callback = clear_memory_callback
        self.get_memory_callback = get_memory_callback
        self.call_chat_callback = call_chat_callback
        self.chat_context_callback = chat_context_callback
        self.save_exchange_callback = save_exchange_callback
        self.decide_action_callback = decide_action_callback
        self.action_decision_factory = action_decision_factory

    def call(self, method, payload, timeout=15):
        token = self.configured_value("telegram_bot_token")
        if not token:
            raise TelegramUnavailable("Telegram n'est pas configuré.")
        request = Request(
            f"https://api.telegram.org/bot{token}/{method}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self.urlopen(request, timeout=timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError):
            raise TelegramUnavailable(
                "L'API Telegram est indisponible."
            ) from None
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise TelegramUnavailable("L'API Telegram a refusé la requête.")
        return result.get("result")

    def send_message(self, chat_id, text, alert=None):
        payload = {"chat_id": chat_id, "text": text[:3900]}
        action = alert.get("action") if isinstance(alert, dict) else None
        if isinstance(action, dict):
            proposal_id = action.get("proposal_id")
            if isinstance(proposal_id, str):
                payload["reply_markup"] = {
                    "inline_keyboard": [
                        [
                            {
                                "text": "Valider",
                                "callback_data": (
                                    f"action:approve:{proposal_id}"
                                ),
                            },
                            {
                                "text": "Refuser",
                                "callback_data": (
                                    f"action:reject:{proposal_id}"
                                ),
                            },
                        ]
                    ]
                }
        return self.call_callback("sendMessage", payload)

    def send_document(self, chat_id, filename, pdf, caption):
        token = self.configured_value("telegram_bot_token")
        if not token:
            raise TelegramUnavailable("Telegram n'est pas configuré.")
        boundary = "nodex-" + uuid4().hex
        parts = [
            (
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="chat_id"\r\n\r\n'
                f"{chat_id}\r\n"
            ),
            (
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="caption"\r\n\r\n'
                f"{caption}\r\n"
            ),
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="document"; '
                f'filename="{filename}"\r\n'
                "Content-Type: application/pdf\r\n\r\n"
            ),
        ]
        body = (
            "".join(parts).encode("utf-8")
            + pdf
            + f"\r\n--{boundary}--\r\n".encode("utf-8")
        )
        request = Request(
            f"https://api.telegram.org/bot{token}/sendDocument",
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
            method="POST",
        )
        try:
            with self.urlopen(request, timeout=15) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError):
            raise TelegramUnavailable(
                "L'API Telegram est indisponible."
            ) from None
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise TelegramUnavailable("L'API Telegram a refusé la requête.")
        return result.get("result")

    def send_alerts(self, alerts, chat_id, include_all=False):
        selected = [
            alert
            for alert in alerts
            if include_all or alert.get("priority") in ("P1", "P2")
        ]
        if not selected:
            send_message = self.send_message_callback or self.send_message
            send_message(
                chat_id,
                "Aucune alerte à afficher."
                if include_all
                else "Aucune nouvelle alerte P1/P2.",
            )
            return
        send_message = self.send_message_callback or self.send_message
        for alert in selected:
            priority = alert.get("priority", "Priorité inconnue")
            text = (
                f"{priority} · {alert['title']}\n"
                f"{alert['evidence']}\n"
                f"Recommandation : {alert['recommendation']}"
            )
            if isinstance(alert.get("action"), dict):
                text += "\nAction autorisée : " + alert["action"]["command"]
            send_message(chat_id, text, alert)

    def notify_priority_alerts(self, alerts, admin_user_id, already_sent):
        active_ids = {
            alert["id"]
            for alert in alerts
            if alert.get("priority") in ("P1", "P2")
        }
        updated = set(already_sent)
        send_alerts = self.send_alerts_callback or self.send_alerts
        for alert in alerts:
            if (
                alert.get("priority") in ("P1", "P2")
                and alert["id"] not in updated
            ):
                send_alerts([alert], admin_user_id)
                updated.add(alert["id"])
        return updated.intersection(active_ids)

    def process_update(self, update, admin_user_id):
        if not isinstance(update, dict):
            return
        callback = update.get("callback_query")
        if isinstance(callback, dict):
            self._process_callback(callback, admin_user_id)
            return
        message = update.get("message")
        if isinstance(message, dict):
            self._process_message(message, admin_user_id)

    def _process_callback(self, callback, admin_user_id):
        sender = callback.get("from")
        message = callback.get("message")
        if (
            not isinstance(sender, dict)
            or str(sender.get("id", "")) != admin_user_id
            or not isinstance(message, dict)
            or not isinstance(message.get("chat"), dict)
            or str(message["chat"].get("id", "")) != admin_user_id
        ):
            return
        data = callback.get("data")
        callback_id = callback.get("id")
        parts = data.split(":", 2) if isinstance(data, str) else []
        if (
            not isinstance(callback_id, str)
            or len(parts) != 3
            or parts[0] != "action"
            or len(parts[2]) < 20
            or len(parts[2]) > 128
        ):
            return
        decision = parts[1]
        if decision not in ("approve", "reject"):
            return
        try:
            outcome = self.decide_action_callback(
                self.action_decision_factory(
                    proposal_id=parts[2],
                    decision=decision,
                )
            )
            reply = outcome["result"]
        except HTTPException as error:
            reply = str(error.detail)
        self.call_callback(
            "answerCallbackQuery",
            {
                "callback_query_id": callback_id,
                "text": reply[:180],
            },
        )
        self.call_callback(
            "editMessageReplyMarkup",
            {
                "chat_id": admin_user_id,
                "message_id": message.get("message_id"),
                "reply_markup": {"inline_keyboard": []},
            },
        )

    def _process_message(self, message, admin_user_id):
        sender = message.get("from")
        chat = message.get("chat")
        text = message.get("text")
        if (
            not isinstance(sender, dict)
            or str(sender.get("id", "")) != admin_user_id
            or not isinstance(chat, dict)
            or str(chat.get("id", "")) != admin_user_id
            or not isinstance(text, str)
            or not text.strip()
        ):
            return
        message_text = text.strip()[:4000]
        send_message = self.send_message_callback or self.send_message
        if message_text.split(maxsplit=1)[0].casefold() in ("/alertes", "/all"):
            payload = self.get_server_status_callback()
            send_alerts = self.send_alerts_callback or self.send_alerts
            send_alerts(payload["alerts"], admin_user_id, include_all=True)
            return
        if message_text.casefold() in ("/oublier", "/forget"):
            try:
                self.clear_memory_callback()
            except (OSError, sqlite3.Error):
                self.logger.exception(
                    "Impossible d’effacer la mémoire de conversation Telegram."
                )
                send_message(
                    admin_user_id,
                    "Impossible d’effacer l’historique pour le moment.",
                )
                return
            send_message(
                admin_user_id,
                "L’historique de conversation a été effacé.",
            )
            return
        if message_text.casefold() in ("/start", "/help"):
            send_message(
                admin_user_id,
                "Je transmets les nouvelles alertes P1/P2. Tu peux m’écrire "
                "directement pour discuter avec l’agent. Envoie /alertes pour "
                "consulter toutes les priorités, /oublier pour effacer "
                "l’historique, ou /help pour cette aide.",
            )
            return
        try:
            history = self.get_memory_callback()
            result = self.call_chat_callback(
                message_text,
                self.chat_context_callback(None),
                history=history,
            )
        except HTTPException as error:
            send_message(
                admin_user_id,
                str(error.detail)[:3800] + "\n\nOutils utilisés : aucun",
            )
            return
        except (OSError, sqlite3.Error):
            self.logger.exception(
                "La mémoire de conversation Telegram est indisponible."
            )
            send_message(
                admin_user_id,
                "La mémoire de conversation est indisponible; réessaie plus tard.",
            )
            return
        if result is None:
            answer = (
                "L’agent n’est pas configuré. Renseigne l’URL, le modèle et la "
                "clé IA dans les paramètres NODEX.\n\n"
                "Outils utilisés : aucun"
            )
        else:
            tools_text = ", ".join(result["tools_used"]) or "aucun"
            answer = result["answer"] + "\n\nOutils utilisés : " + tools_text
            try:
                self.save_exchange_callback(message_text, result["answer"])
            except (OSError, sqlite3.Error):
                self.logger.exception(
                    "Impossible d’enregistrer la conversation Telegram."
                )
                answer += "\n\nAttention : l’historique n’a pas pu être enregistré."
        send_message(admin_user_id, answer)

    def worker(self, stop_event):
        next_status_check = 0.0
        offset = 0
        while not stop_event.is_set():
            admin_user_id = self.configured_value("telegram_admin_user_id")
            if not admin_user_id or not self.configured_value(
                "telegram_bot_token"
            ):
                stop_event.wait(5)
                continue
            try:
                updates = self.call_callback(
                    "getUpdates",
                    {
                        "offset": offset,
                        "timeout": 10,
                        "allowed_updates": ["message", "callback_query"],
                    },
                    timeout=15,
                )
                if isinstance(updates, list):
                    for update in updates:
                        if not isinstance(update, dict):
                            continue
                        update_id = update.get("update_id")
                        if isinstance(update_id, int):
                            offset = max(offset, update_id + 1)
                        self.process_update_callback(update, admin_user_id)
                    if not updates:
                        stop_event.wait(0.25)
                if time.monotonic() >= next_status_check:
                    status = self.get_server_status_callback()
                    self.notify_callback(
                        status["alerts"],
                        admin_user_id,
                    )
                    next_status_check = time.monotonic() + 10
            except TelegramUnavailable:
                self.logger.warning(
                    "La connexion au Bot API Telegram a échoué."
                )
                stop_event.wait(5)
            except HTTPException:
                self.logger.warning(
                    "La collecte NODEX du bot Telegram a échoué."
                )
                stop_event.wait(5)
            except (OSError, subprocess.SubprocessError):
                self.logger.exception(
                    "La boucle Telegram a rencontré une erreur système."
                )
                stop_event.wait(5)
