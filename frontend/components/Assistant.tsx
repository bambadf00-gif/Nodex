import { useEffect, useState } from "react";

const assistantLogo = new URL(
  "../asssets/nodex-assistant.svg",
  import.meta.url,
).href;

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
  onActionCompleted: () => void;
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

function isChatHistory(
  value: unknown,
): value is { messages: ChatMessage[] } {
  return (
    typeof value === "object" &&
    value !== null &&
    "messages" in value &&
    Array.isArray(value.messages) &&
    value.messages.every(
      (item) =>
        typeof item === "object" &&
        item !== null &&
        "id" in item &&
        typeof item.id === "number" &&
        "role" in item &&
        (item.role === "user" || item.role === "assistant") &&
        "text" in item &&
        typeof item.text === "string",
    )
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
  onActionCompleted,
}: AssistantProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!token.trim()) {
      setError("Connecte le serveur dans Paramètres pour utiliser l’assistant.");
      return;
    }

    let active = true;
    setError("");
    void fetch("/api/chat/history", {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then(async (response) => {
        const body: unknown = await response.json().catch(() => null);
        if (!response.ok) {
          throw new Error(responseError(response.status, body));
        }
        if (!isChatHistory(body)) {
          throw new Error("Historique de conversation invalide.");
        }
        if (active) setMessages(body.messages);
      })
      .catch((loadError: unknown) => {
        if (active) {
          setError(
            loadError instanceof Error
              ? loadError.message
              : "Impossible de charger l’historique.",
          );
        }
      });
    return () => {
      active = false;
    };
  }, [token]);

  async function sendMessage() {
    const message = draft.trim();
    if (!message || busy) return;

    setDraft("");
    setError("");
    setBusy(true);
    setMessages((current) => [
      ...current,
      { id: Date.now() + current.length, role: "user", text: message },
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
          id: Date.now() + current.length,
          role: "assistant",
          text: body.answer,
          toolsUsed: body.tools_used ?? [],
        },
      ]);
      if (body.tools_used?.includes("approval_command")) {
        onActionCompleted();
      }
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

  async function clearHistory() {
    if (busy) return;
    setError("");
    try {
      const response = await fetch("/api/chat/history", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(responseError(response.status, body));
      }
      setMessages([]);
    } catch (clearError) {
      setError(
        clearError instanceof Error
          ? clearError.message
          : "Impossible d’effacer l’historique.",
      );
    }
  }

  return (
    <aside className="chat-panel" aria-label="Discussion NODEX">
      <header className="chat-panel__header">
        <div className="chat-panel__identity">
          <span className="chat-panel__avatar" aria-hidden="true">
            <img src={assistantLogo} alt="" />
          </span>
          <div>
            <h2>Assistant IA</h2>
            <p>
              {alertTitle
                ? `Contexte : ${alertTitle}`
                : "État du serveur et alertes masquées"}
            </p>
          </div>
        </div>
        <button type="button" onClick={onClose} aria-label="Fermer la discussion">
          ×
        </button>
      </header>
      <div className="chat-panel__messages" aria-live="polite">
        {messages.length === 0 ? (
          <p className="chat-panel__intro">
            Pose une question sur l’état du serveur. Les actions ne sont
            exécutées qu’après une confirmation explicite.
            {alertId ? (
              <>
                {" Pour confirmer une proposition SSH ici, utilise "}
                <code>/confirmer-session</code>,{" "}
                <code>/confirmer-blocage-ip</code> ou{" "}
                <code>/confirmer-mot-de-passe</code>. Tu peux aussi écrire
                exactement « termine cette session SSH », « bloque cette IP
                pendant 2 minutes » ou « verrouille le mot de passe de ce
                compte ».
              </>
            ) : null}
            {" "}Les 10 derniers échanges sont conservés localement et peuvent
            être effacés ici ou avec /oublier sur Telegram.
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
        {busy ? (
          <div className="assistant-typing" role="status">
            <span>NODEX prépare sa réponse</span>
            <span className="assistant-typing__dots" aria-hidden="true">
              <i />
              <i />
              <i />
            </span>
          </div>
        ) : null}
      </div>
      {error ? <p className="notice notice--error">{error}</p> : null}
      {messages.length > 0 ? (
        <button
          type="button"
          className="chat-memory-clear"
          onClick={() => void clearHistory()}
          disabled={busy}
        >
          Effacer l’historique
        </button>
      ) : null}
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
          disabled={!token.trim() || busy}
        />
        <button
          type="submit"
          disabled={!token.trim() || busy || !draft.trim()}
          title={!token.trim() ? "Connecte le serveur pour envoyer une question." : undefined}
        >
          Envoyer
        </button>
      </form>
    </aside>
  );
}
