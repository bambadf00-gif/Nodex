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
  const [llmProvider, setLlmProvider] = useState<LlmProvider>("gemini");
  const [model, setModel] = useState("");
  const [llmApiKeys, setLlmApiKeys] = useState("");
  const [telegramToken, setTelegramToken] = useState("");
  const [adminUserId, setAdminUserId] = useState("");
  const [clearLlmApiKey, setClearLlmApiKey] = useState(false);
  const [clearTelegramToken, setClearTelegramToken] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setLlmProvider(settings.llm_provider);
    setModel(settings.llm_model);
    setAdminUserId(settings.telegram_admin_user_id);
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
    });
    if (!saved) return;
    setLlmApiKeys("");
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
          Les clés LLM et le token Telegram sont gardés dans SQLite sur le
          serveur et ne sont jamais renvoyés par l’API. La base les stocke en
          clair : protège son fichier et ses sauvegardes.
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
            <p>
              Jeton d’accès API mémorisé dans le stockage local de ce navigateur.
            </p>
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
                Choisis le fournisseur et un modèle compatible. L’URL est
                configurée automatiquement.{" "}
                {settings?.agent_configured
                  ? "L’agent est configuré."
                  : "Ajoute une clé API pour le fournisseur choisi."}
              </p>
            </div>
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
                Clés API {llmProvider === "gemini" ? "Gemini" : "Groq"} (une par ligne){" "}
                {apiKeyCount > 0
                  ? `(${apiKeyCount} enregistrée${apiKeyCount === 1 ? "" : "s"})`
                  : ""}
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
                    ? "Laisser vide pour conserver les clés; saisir une clé par ligne pour les remplacer"
                    : `Saisis une clé API ${llmProvider === "gemini" ? "Gemini" : "Groq"} par ligne`
                }
              />
            </label>
            <p className="settings-fields__wide">
              Jusqu’à 10 clés pour ce fournisseur. NODEX essaie la suivante
              si la clé est refusée ou si sa limite/quota est atteint. Les clés
              de Gemini et Groq sont conservées séparément.
            </p>
            {apiKeyCount > 0 ? (
              <label className="settings-clear">
                <input
                  type="checkbox"
                  checked={clearLlmApiKey}
                  onChange={(event) => setClearLlmApiKey(event.target.checked)}
                />
                Effacer toutes les clés API enregistrées dans SQLite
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
                Effacer le token Telegram enregistré dans SQLite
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
