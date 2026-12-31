"""Dashboard chat workflow, approval commands and history endpoints."""

import sqlite3

from fastapi import HTTPException


class ChatWorkflowService:
    def __init__(
        self,
        *,
        app_state,
        approval_actions,
        decide_action,
        admin_client_ip,
        save_exchange,
        get_memory,
        clear_memory,
        agent_is_configured,
        chat_context,
        call_chat_model,
        logger,
    ):
        self.app_state = app_state
        self.approval_actions = approval_actions
        self.decide_action = decide_action
        self.admin_client_ip = admin_client_ip
        self.save_exchange = save_exchange
        self.get_memory = get_memory
        self.clear_memory = clear_memory
        self.agent_is_configured = agent_is_configured
        self.chat_context = chat_context
        self.call_chat_model = call_chat_model
        self.logger = logger

    def chat(self, request, http_request):
        message = request.message.strip()
        approval_action = self.approval_actions.get(message.casefold())
        if approval_action is not None:
            return self._approval(message, request.alert_id, http_request)
        if not self.agent_is_configured():
            return {"answer": "Agent non configuré.", "tools_used": []}
        try:
            history = self.get_memory()
            context = self.chat_context(request.alert_id)
            result = self.call_chat_model(
                message,
                context,
                history=history,
            )
        except (OSError, sqlite3.Error):
            self.logger.exception("La mémoire de conversation est indisponible.")
            raise HTTPException(
                status_code=503,
                detail="La mémoire de conversation est indisponible.",
            ) from None
        if result is None:
            return {"answer": "Agent non configuré.", "tools_used": []}
        try:
            self.save_exchange(message, result["answer"])
        except (OSError, sqlite3.Error):
            self.logger.exception("Impossible d’enregistrer la conversation.")
            raise HTTPException(
                status_code=503,
                detail="Impossible d’enregistrer la conversation.",
            ) from None
        return result

    def _approval(self, message, alert_id, http_request):
        approval_action = self.approval_actions.get(message.casefold())
        if alert_id is None:
            answer = (
                "Ouvre d’abord la discussion depuis l’alerte SSH concernée, "
                "puis renvoie la commande de confirmation."
            )
        else:
            proposal_key = f"{alert_id}:{approval_action}"
            with self.app_state.action_lock:
                pending = self.app_state.pending_actions.get(proposal_key)
                proposal_id = (
                    pending.get("proposal_id")
                    if pending is not None
                    else None
                )
            if proposal_id is None:
                answer = (
                    "Aucune proposition active de ce type pour cette alerte; "
                    "aucune action n’a été exécutée."
                )
            else:
                decision = self.decide_action(
                    proposal_id,
                    "approve",
                    self.admin_client_ip(http_request),
                )
                answer = decision["result"]
        try:
            self.save_exchange(message, answer)
        except (OSError, sqlite3.Error):
            self.logger.exception("Impossible d’enregistrer la décision du chat.")
            raise HTTPException(
                status_code=503,
                detail="Impossible d’enregistrer la décision du chat.",
            ) from None
        return {"answer": answer, "tools_used": ["approval_command"]}

    def history(self):
        try:
            return {"messages": self.get_memory()}
        except (OSError, sqlite3.Error):
            self.logger.exception("La mémoire de conversation est indisponible.")
            raise HTTPException(
                status_code=503,
                detail="La mémoire de conversation est indisponible.",
            ) from None

    def clear_history(self):
        try:
            self.clear_memory()
        except (OSError, sqlite3.Error):
            self.logger.exception("Impossible d’effacer la mémoire de conversation.")
            raise HTTPException(
                status_code=503,
                detail="Impossible d’effacer la mémoire de conversation.",
            ) from None
        return {"deleted": True}
