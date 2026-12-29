import { useState } from "react";

type ChatMessage = {
  id: number;
  role: "user" | "assistant";
  text: string;
  toolsUsed?: string[];
};

type AssistantProps = {
  token: string;
  alertId: string | null;
  alertTitle?: string;
  onClose: () => void;
};

function isChatResponse(
  value: unknown,
): value is { answer: string; tools_used?: string[] } {
  return (
    typeof value === "object" &&
    value !== null &&
    "answer" in value &&
    typeof value.answer === "string" &&
    (!("tools_used" in value) ||
      (Array.isArray(value.tools_used) &&
        value.tools_used.every((tool) => typeof tool === "string")))
  );
}

function responseError(status: number, body: unknown): string {
  if (status === 401) return "Jeton NODEX invalide ou absent.";
  if (
    typeof body === "object" &&
    body !== null &&
    "detail" in body &&
    typeof body.detail === "string" &&
    body.detail.length > 0
  ) {
    return body.detail;
  }
  return `Le backend a répondu avec le statut HTTP ${status}.`;
}

export function Assistant({
  token,
  alertId,
  alertTitle,
  onClose,
}: AssistantProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function sendMessage() {
    const message = draft.trim();
    if (!message || busy) return;

    setDraft("");
    setError("");
    setBusy(true);
    setMessages((current) => [
      ...current,
      { id: current.length, role: "user", text: message },
    ]);

    try {
      const response = await fetch("/api/chat", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ message, alert_id: alertId }),
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(responseError(response.status, body));
      }
      if (!isChatResponse(body)) {
        throw new Error("Réponse invalide du backend de l’agent.");
      }
      setMessages((current) => [
        ...current,
        {
          id: current.length,
          role: "assistant",
          text: body.answer,
          toolsUsed: body.tools_used ?? [],
        },
      ]);
    } catch (sendError) {
      setError(
        sendError instanceof Error
          ? sendError.message
          : "L’agent n’a pas pu répondre.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <aside className="chat-panel" aria-label="Discussion NODEX">
      <header className="chat-panel__header">
        <div>
          <h2>Assistant NODEX</h2>
          <p>
            {alertTitle
              ? `Contexte : ${alertTitle}`
              : "État du serveur et alertes masquées"}
          </p>
        </div>
        <button type="button" onClick={onClose} aria-label="Fermer la discussion">
          ×
        </button>
      </header>
      <div className="chat-panel__messages" aria-live="polite">
        {messages.length === 0 ? (
          <p className="chat-panel__intro">
            Pose une question sur l’état du serveur. L’agent n’exécute aucune action.
          </p>
        ) : null}
        {messages.map((item) => (
          <p className={`chat-message chat-message--${item.role}`} key={item.id}>
            {item.text}
            {item.role === "assistant" ? (
              <span className="chat-message__tools">
                Outils utilisés :{" "}
                {item.toolsUsed?.length ? item.toolsUsed.join(", ") : "aucun"}
              </span>
            ) : null}
          </p>
        ))}
        {busy ? <p className="chat-panel__intro">Réponse en cours…</p> : null}
      </div>
      {error ? <p className="notice notice--error">{error}</p> : null}
      <form
        className="chat-panel__form"
        onSubmit={(event) => {
          event.preventDefault();
          void sendMessage();
        }}
      >
        <input
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          placeholder="Écris ta question…"
          aria-label="Question à l’agent"
          disabled={busy}
        />
        <button type="submit" disabled={busy || !draft.trim()}>
          Envoyer
        </button>
      </form>
    </aside>
  );
}
