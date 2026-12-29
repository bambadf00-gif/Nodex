import { useEffect, useState, type FormEvent } from "react";

export type ServerSettings = {
  llm_base_url: string;
  llm_model: string;
  llm_api_key_configured: boolean;
  telegram_bot_token_configured: boolean;
  telegram_admin_user_id: string;
  agent_configured: boolean;
};

export type RuntimeSettingsUpdate = {
  llm_base_url: string;
  llm_model: string;
  llm_api_key?: string;
  clear_llm_api_key: boolean;
  telegram_bot_token?: string;
  clear_telegram_bot_token: boolean;
  telegram_admin_user_id: string;
};

type SettingsPanelProps = {
  apiToken: string;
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
  settings,
  saving,
  message,
  error,
  onApiTokenChange,
  onConnect,
  onSave,
}: SettingsPanelProps) {
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [llmApiKey, setLlmApiKey] = useState("");
  const [telegramToken, setTelegramToken] = useState("");
  const [adminUserId, setAdminUserId] = useState("");
  const [clearLlmApiKey, setClearLlmApiKey] = useState(false);
  const [clearTelegramToken, setClearTelegramToken] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setBaseUrl(settings.llm_base_url);
    setModel(settings.llm_model);
    setAdminUserId(settings.telegram_admin_user_id);
  }, [settings]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const saved = await onSave({
      llm_base_url: baseUrl.trim(),
      llm_model: model.trim(),
      llm_api_key: llmApiKey.trim() || undefined,
      clear_llm_api_key: clearLlmApiKey,
      telegram_bot_token: telegramToken.trim() || undefined,
      clear_telegram_bot_token: clearTelegramToken,
      telegram_admin_user_id: adminUserId.trim(),
    });
    if (!saved) return;
    setLlmApiKey("");
    setTelegramToken("");
    setClearLlmApiKey(false);
    setClearTelegramToken(false);
  }

  return (
    <main className="settings-page">
      <header className="settings-page__intro">
        <p className="eyebrow">Configuration</p>
        <h2>Paramètres du serveur</h2>
        <p>
          Les clés sont envoyées directement au backend puis gardées en mémoire
          jusqu’à son redémarrage. Le navigateur ne les conserve pas durablement
          et l’API ne les renvoie jamais.
        </p>
        <p className="settings-page__warning">
          Utilise cette page sur un réseau privé de confiance; préfère HTTPS
          avant d’y saisir des secrets.
        </p>
      </header>

      <section className="settings-card" aria-labelledby="api-settings-heading">
        <div className="settings-card__heading">
          <div className="settings-card__icon" aria-hidden="true">
            API
          </div>
          <div>
            <h3 id="api-settings-heading">Connexion NODEX</h3>
            <p>Jeton d’accès API, gardé uniquement en mémoire dans le navigateur.</p>
          </div>
        </div>
        <div className="settings-api-row">
          <label className="token-field">
            <span>Jeton API NODEX</span>
            <input
              type="password"
              value={apiToken}
              onChange={(event) => onApiTokenChange(event.target.value)}
              autoComplete="off"
              spellCheck={false}
              placeholder="Saisis le jeton du backend"
            />
          </label>
          <button
            className="refresh-button"
            type="button"
            onClick={onConnect}
            disabled={!apiToken.trim()}
          >
            Connecter
          </button>
        </div>
      </section>

      <form className="settings-form" onSubmit={(event) => void submit(event)}>
        <section className="settings-card" aria-labelledby="llm-settings-heading">
          <div className="settings-card__heading">
            <div className="settings-card__icon" aria-hidden="true">
              AI
            </div>
            <div>
              <h3 id="llm-settings-heading">Agent IA</h3>
              <p>
                Compatible OpenAI, dont Gemini.{" "}
                {settings?.agent_configured
                  ? "L’agent est configuré."
                  : "Renseigne l’endpoint, le modèle et la clé."}
              </p>
            </div>
          </div>
          <div className="settings-fields">
            <label className="token-field">
              <span>URL de base</span>
              <input
                type="url"
                value={baseUrl}
                onChange={(event) => setBaseUrl(event.target.value)}
                placeholder="https://generativelanguage.googleapis.com/v1beta/openai"
              />
            </label>
            <label className="token-field">
              <span>Modèle</span>
              <input
                value={model}
                onChange={(event) => setModel(event.target.value)}
                placeholder="gemini-2.5-flash"
              />
            </label>
            <label className="token-field settings-fields__wide">
              <span>
                Clé API Gemini{" "}
                {settings?.llm_api_key_configured ? "(déjà configurée)" : ""}
              </span>
              <input
                type="password"
                value={llmApiKey}
                onChange={(event) => {
                  setLlmApiKey(event.target.value);
                  setClearLlmApiKey(false);
                }}
                autoComplete="new-password"
                placeholder={
                  settings?.llm_api_key_configured
                    ? "Laisser vide pour conserver la clé"
                    : "Saisis la clé API Gemini"
                }
              />
            </label>
            {settings?.llm_api_key_configured ? (
              <label className="settings-clear">
                <input
                  type="checkbox"
                  checked={clearLlmApiKey}
                  onChange={(event) => setClearLlmApiKey(event.target.checked)}
                />
                Effacer la clé API enregistrée en mémoire
              </label>
            ) : null}
          </div>
        </section>

        <section className="settings-card" aria-labelledby="telegram-settings-heading">
          <div className="settings-card__heading">
            <div className="settings-card__icon" aria-hidden="true">
              TG
            </div>
            <div>
              <h3 id="telegram-settings-heading">Notifications Telegram</h3>
              <p>
                {settings?.telegram_bot_token_configured
                  ? "Le bot est configuré et surveille les alertes P1/P2."
                  : "Ajoute le token du bot pour activer les notifications."}
              </p>
            </div>
          </div>
          <div className="settings-fields">
            <label className="token-field">
              <span>
                Token du bot{" "}
                {settings?.telegram_bot_token_configured
                  ? "(déjà configuré)"
                  : ""}
              </span>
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
                    ? "Laisser vide pour conserver le token"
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
                Effacer le token Telegram enregistré en mémoire
              </label>
            ) : null}
          </div>
        </section>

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
