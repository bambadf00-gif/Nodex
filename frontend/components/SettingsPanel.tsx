import { useEffect, useState, type FormEvent } from "react";

type LlmProvider = "gemini" | "groq";

export type ServerSettings = {
  llm_base_url: string;
  llm_provider: LlmProvider;
  llm_models: Record<LlmProvider, string[]>;
  llm_model: string;
  llm_api_key_configured: boolean;
  llm_api_key_count: number;
  llm_api_key_counts: Record<LlmProvider, number>;
  telegram_bot_token_configured: boolean;
  telegram_admin_user_id: string;
  email_recipient: string;
  agent_configured: boolean;
};

export type RuntimeSettingsUpdate = {
  llm_provider: LlmProvider;
  llm_model: string;
  llm_api_key?: string;
  llm_api_keys?: string[];
  clear_llm_api_key: boolean;
  telegram_bot_token?: string;
  clear_telegram_bot_token: boolean;
  telegram_admin_user_id: string;
  email_recipient: string;
};

type SettingsPanelProps = {
  apiToken: string;
  connected: boolean;
  settings: ServerSettings | null;
  saving: boolean;
  message: string;
  error: string;
  onApiTokenChange: (value: string) => void;
  onConnect: () => void;
  onSave: (value: RuntimeSettingsUpdate) => Promise<boolean>;
};

export function SettingsPanel({
  apiToken,
  connected,
  settings,
  saving,
  message,
  error,
  onApiTokenChange,
  onConnect,
  onSave,
}: SettingsPanelProps) {
  const [llmProvider, setLlmProvider] = useState<LlmProvider>("gemini");
  const [model, setModel] = useState("");
  const [llmApiKeys, setLlmApiKeys] = useState("");
  const [telegramToken, setTelegramToken] = useState("");
  const [adminUserId, setAdminUserId] = useState("");
  const [emailRecipient, setEmailRecipient] = useState("");
  const [apiTokenDraft, setApiTokenDraft] = useState("");
  const [clearLlmApiKey, setClearLlmApiKey] = useState(false);
  const [clearTelegramToken, setClearTelegramToken] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setLlmProvider(settings.llm_provider);
    setModel(settings.llm_model);
    setAdminUserId(settings.telegram_admin_user_id);
    setEmailRecipient(settings.email_recipient);
  }, [settings]);

  const modelOptions = settings?.llm_models[llmProvider] ?? [];
  const visibleModelOptions =
    model && !modelOptions.includes(model)
      ? [model, ...modelOptions]
      : modelOptions;
  const apiKeyCount = settings?.llm_api_key_counts[llmProvider] ?? 0;

  function changeProvider(value: string) {
    if (value !== "gemini" && value !== "groq") return;
    setLlmProvider(value);
    setModel(settings?.llm_models[value][0] ?? "");
    setLlmApiKeys("");
    setClearLlmApiKey(false);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const saved = await onSave({
      llm_provider: llmProvider,
      llm_model: model.trim(),
      llm_api_keys:
        llmApiKeys.trim().length > 0
          ? llmApiKeys
              .split(/\r?\n/)
              .map((key) => key.trim())
              .filter(Boolean)
          : undefined,
      clear_llm_api_key: clearLlmApiKey,
      telegram_bot_token: telegramToken.trim() || undefined,
      clear_telegram_bot_token: clearTelegramToken,
      telegram_admin_user_id: adminUserId.trim(),
      email_recipient: emailRecipient.trim(),
    });
    if (!saved) return;
    setApiTokenDraft("");
    setLlmApiKeys("");
    setTelegramToken("");
    setClearLlmApiKey(false);
    setClearTelegramToken(false);
  }

  return (
    <main className="settings-page">
      <header className="settings-page__intro">
        <h2>Paramètres</h2>
      </header>

      <section
        className="settings-card settings-card--connection"
        aria-labelledby="api-settings-heading"
      >
        <div className="settings-card__heading">
          <h3 id="api-settings-heading">Connexion Nodex</h3>
          <span
            className={`settings-status${connected ? " is-ready" : ""}`}
            role="status"
          >
            {connected ? "Connecté" : "Non connecté"}
          </span>
        </div>
        <div className="settings-api-row">
          <label className="token-field">
            <span>Jeton API Nodex</span>
            <input
              type="password"
              value={apiTokenDraft}
              onChange={(event) => {
                setApiTokenDraft(event.target.value);
                onApiTokenChange(event.target.value);
              }}
              autoComplete="off"
              spellCheck={false}
              placeholder={
                apiToken
                  ? "Jeton mémorisé · laisser vide pour le conserver"
                  : "Saisis le jeton du backend"
              }
            />
          </label>
          <button
            className="refresh-button"
            type="button"
            onClick={() => {
              onConnect();
              setApiTokenDraft("");
            }}
            disabled={!apiToken.trim()}
          >
            Connecter
          </button>
        </div>
      </section>

      <form className="settings-form" onSubmit={(event) => void submit(event)}>
        <section
          className="settings-card settings-card--agent"
          aria-labelledby="llm-settings-heading"
        >
          <div className="settings-card__heading">
            <h3 id="llm-settings-heading">Agent IA</h3>
            <span
              className={`settings-status${settings?.agent_configured ? " is-ready" : ""}`}
              role="status"
            >
              {settings
                ? settings.agent_configured
                  ? "Configuré"
                  : "À configurer"
                : "En attente"}
            </span>
          </div>
          <div className="settings-fields">
            <label className="token-field">
              <span>Fournisseur</span>
              <select
                value={llmProvider}
                onChange={(event) => changeProvider(event.target.value)}
              >
                <option value="gemini">Google Gemini</option>
                <option value="groq">Groq</option>
              </select>
            </label>
            <label className="token-field">
              <span>Modèle{" "}
                {modelOptions.length === 0 ? "(charge la configuration)" : ""}
              </span>
              <select
                value={model}
                onChange={(event) => setModel(event.target.value)}
                disabled={visibleModelOptions.length === 0}
              >
                {visibleModelOptions.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>
            <label className="token-field settings-fields__wide">
              <span>
                Clés API
                {apiKeyCount > 0
                  ? ` (${apiKeyCount} enregistrées, une par ligne)`
                  : " (une par ligne)"}
              </span>
              <textarea
                rows={4}
                value={llmApiKeys}
                onChange={(event) => {
                  setLlmApiKeys(event.target.value);
                  setClearLlmApiKey(false);
                }}
                autoComplete="new-password"
                placeholder={
                  apiKeyCount > 0
                    ? "Laisser vide pour conserver les clés"
                    : `Saisis une clé API ${llmProvider === "gemini" ? "Gemini" : "Groq"} par ligne`
                }
              />
            </label>
            {apiKeyCount > 0 ? (
              <label className="settings-clear">
                <input
                  type="checkbox"
                  checked={clearLlmApiKey}
                  onChange={(event) => setClearLlmApiKey(event.target.checked)}
                />
                Effacer toutes les clés
              </label>
            ) : null}
          </div>
        </section>

        <section
          className="settings-card settings-card--telegram"
          aria-labelledby="telegram-settings-heading"
        >
          <div className="settings-card__heading">
            <h3 id="telegram-settings-heading">Notifications Telegram</h3>
            <span
              className={`settings-status${settings?.telegram_bot_token_configured ? " is-ready" : ""}`}
            >
              {settings
                ? settings.telegram_bot_token_configured
                  ? "Alertes P1 et P2"
                  : "À configurer"
                : "En attente"}
            </span>
          </div>
          <div className="settings-fields">
            <label className="token-field">
              <span>Token du bot</span>
              <input
                type="password"
                value={telegramToken}
                onChange={(event) => {
                  setTelegramToken(event.target.value);
                  setClearTelegramToken(false);
                }}
                autoComplete="new-password"
                placeholder={
                  settings?.telegram_bot_token_configured
                    ? "Déjà configuré · laisser vide pour conserver"
                    : "Saisis le token donné par BotFather"
                }
              />
            </label>
            <label className="token-field">
              <span>ID numérique Telegram de l’admin</span>
              <input
                inputMode="numeric"
                value={adminUserId}
                onChange={(event) => setAdminUserId(event.target.value)}
                placeholder="Ex. 123456789"
                autoComplete="off"
              />
            </label>
            {settings?.telegram_bot_token_configured ? (
              <label className="settings-clear">
                <input
                  type="checkbox"
                  checked={clearTelegramToken}
                  onChange={(event) =>
                    setClearTelegramToken(event.target.checked)
                  }
                />
                Effacer le token
              </label>
            ) : null}
          </div>
        </section>

        <section
          className="settings-card settings-card--email"
          aria-labelledby="email-settings-heading"
        >
          <div className="settings-card__heading">
            <h3 id="email-settings-heading">Notifications e-mail</h3>
            <span className={`settings-status${settings?.email_recipient ? " is-ready" : ""}`}>
              {settings
                ? settings.email_recipient
                  ? "Alertes P1 et P2"
                  : "À configurer"
                : "En attente"}
            </span>
          </div>
          <div className="settings-fields">
            <label className="token-field">
              <span>Adresse e-mail destinataire</span>
              <input
                type="email"
                value={emailRecipient}
                onChange={(event) => setEmailRecipient(event.target.value)}
                placeholder="admin@example.com"
                autoComplete="email"
              />
            </label>
          </div>
          <p className="settings-help">
            Les alertes P1/P2 sont envoyées via la commande locale sendmail.
          </p>
        </section>

        <p className="settings-security-note">
          Les clés et le token sont stockés en clair dans SQLite : protège la
          base et ses sauvegardes, et utilise HTTPS.
        </p>
        {error ? (
          <p className="notice notice--error" role="alert">
            {error}
          </p>
        ) : null}
        {message ? (
          <p className="notice notice--success" role="status">
            {message}
          </p>
        ) : null}
        <button
          className="refresh-button settings-save"
          type="submit"
          disabled={saving || !apiToken.trim()}
        >
          {saving ? "Enregistrement…" : "Enregistrer les paramètres"}
        </button>
      </form>
    </main>
  );
}
