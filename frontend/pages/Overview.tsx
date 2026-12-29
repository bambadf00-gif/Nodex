import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Assistant } from "../components/Assistant";
import { PageHeader } from "../components/PageHeader";

type UsageMetric = {
  usage_percent?: number | null;
};

type Partition = {
  mountpoint?: string;
  usage_percent?: number | null;
};

type Incident = {
  id?: string;
  type?: string;
  title?: string;
  severity?: string;
  status?: string;
};

type LogAlert = {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  priority?: AlertPriority;
  date: string;
  count: number;
  evidence: string;
  recommendation: string;
  action?: {
    proposal_id: string;
    command: string;
  };
};

type AlertPriority = "P1" | "P2" | "P3" | "P4";

type ActionHistoryEntry = {
  date: string;
  decision: string;
  result: string;
  status: string;
};

type StatusPayload = {
  timestamp?: string;
  simulation: boolean;
  report: {
    metrics?: {
      cpu?: UsageMetric | null;
      memory?: UsageMetric | null;
      disk?: { partitions?: Partition[] } | null;
    } | null;
    software_inventory?: { total?: number | null } | null;
    summary?: { total_software?: number | null };
    sources?: {
      system_collector?: { status?: string };
      software_inventory?: { status?: string };
    };
  };
  analysis: {
    incidents?: Incident[];
    summary?: { active_incidents?: number };
  };
  alerts?: LogAlert[];
  alerts_error?: string | null;
  action_history?: ActionHistoryEntry[];
};

type TelegramConfig = {
  bot_configured: boolean;
  agent_configured: boolean;
  admin_user_id: string;
};

type MetricCardProps = {
  label: string;
  value: string;
  detail: string;
  accent?: "green" | "amber" | "red";
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isLogAlert(value: unknown): value is LogAlert {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.title === "string" &&
    (value.severity === "critical" ||
      value.severity === "high" ||
      value.severity === "medium" ||
      value.severity === "low") &&
    typeof value.date === "string" &&
    typeof value.count === "number" &&
    typeof value.evidence === "string" &&
    typeof value.recommendation === "string" &&
    (value.priority === undefined ||
      value.priority === "P1" ||
      value.priority === "P2" ||
      value.priority === "P3" ||
      value.priority === "P4") &&
    (value.action === undefined ||
      (isRecord(value.action) &&
        typeof value.action.proposal_id === "string" &&
        typeof value.action.command === "string"))
  );
}

function isTelegramConfig(value: unknown): value is TelegramConfig {
  return (
    isRecord(value) &&
    typeof value.bot_configured === "boolean" &&
    typeof value.agent_configured === "boolean" &&
    typeof value.admin_user_id === "string"
  );
}

function isActionHistoryEntry(value: unknown): value is ActionHistoryEntry {
  return (
    isRecord(value) &&
    typeof value.date === "string" &&
    typeof value.decision === "string" &&
    typeof value.result === "string" &&
    typeof value.status === "string"
  );
}

function isStatusPayload(value: unknown): value is StatusPayload {
  return (
    isRecord(value) &&
    typeof value.simulation === "boolean" &&
    isRecord(value.report) &&
    isRecord(value.analysis) &&
    (value.alerts === undefined ||
      (Array.isArray(value.alerts) && value.alerts.every(isLogAlert))) &&
    (value.alerts_error === undefined ||
      value.alerts_error === null ||
      typeof value.alerts_error === "string") &&
    (value.action_history === undefined ||
      (Array.isArray(value.action_history) &&
        value.action_history.every(isActionHistoryEntry)))
  );
}

function asPercent(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function formatPercent(value: number | null): string {
  return value === null
    ? "Indisponible"
    : `${value.toLocaleString("fr-FR", { maximumFractionDigits: 1 })} %`;
}

function formatTimestamp(value: string | undefined): string {
  if (!value) return "Heure non fournie";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Heure non fournie";
  return new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function formatUpdateTime(value: Date | null): string {
  if (!value) return "En attente";
  return new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(value);
}

function MetricCard({ label, value, detail, accent = "green" }: MetricCardProps) {
  return (
    <article className={`metric-card metric-card--${accent}`}>
      <p className="metric-card__label">{label}</p>
      <p className="metric-card__value">{value}</p>
      <p className="metric-card__detail">{detail}</p>
    </article>
  );
}

function severityLabel(severity: LogAlert["severity"]): string {
  if (severity === "critical") return "Critique";
  if (severity === "high") return "Élevée";
  if (severity === "medium") return "Moyenne";
  return "Faible";
}

function alertPriority(alert: LogAlert): AlertPriority {
  if (alert.priority) return alert.priority;
  if (alert.severity === "critical") return "P1";
  if (alert.severity === "high") return "P2";
  if (alert.severity === "medium") return "P3";
  return "P4";
}

function actionDecisionLabel(decision: string): string {
  if (decision === "approved") return "Validée";
  if (decision === "refused") return "Refusée";
  return decision;
}

function errorText(status: number, detail: unknown): string {
  if (status === 401) return "Jeton invalide ou absent. Vérifie le jeton saisi.";
  if (status === 503) return "L’authentification de l’API n’est pas configurée.";
  if (typeof detail === "string" && detail.length > 0) return detail;
  return `L’API a répondu avec le statut HTTP ${status}.`;
}

export function Overview() {
  const [token, setToken] = useState("");
  const [data, setData] = useState<StatusPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [autoRefreshEnabled, setAutoRefreshEnabled] = useState(false);
  const [paused, setPaused] = useState(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [actionBusyProposalId, setActionBusyProposalId] = useState<
    string | null
  >(null);
  const [actionError, setActionError] = useState("");
  const [actionNotice, setActionNotice] = useState("");
  const [chatOpen, setChatOpen] = useState(false);
  const [chatAlertId, setChatAlertId] = useState<string | null>(null);
  const [telegramAdminUserId, setTelegramAdminUserId] = useState("");
  const [telegramBotConfigured, setTelegramBotConfigured] = useState(false);
  const [telegramAgentConfigured, setTelegramAgentConfigured] = useState(false);
  const [telegramSaving, setTelegramSaving] = useState(false);
  const [telegramMessage, setTelegramMessage] = useState("");
  const requestInFlight = useRef(false);
  const requestVersion = useRef(0);
  const telegramConfigToken = useRef("");

  const refreshStatus = useCallback(async (bearerToken: string) => {
    if (requestInFlight.current) return;
    requestInFlight.current = true;
    const version = requestVersion.current;
    setLoading(true);
    setError("");

    try {
      const response = await fetch("/api/v1/status", {
        headers: { Authorization: `Bearer ${bearerToken}` },
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        if (version === requestVersion.current) {
          setError(
            errorText(
              response.status,
              isRecord(body) ? body.detail : undefined,
            ),
          );
        }
        return;
      }
      if (!isStatusPayload(body)) {
        if (version === requestVersion.current) {
          setError("La réponse de l’API ne contient pas l’état NODEX attendu.");
        }
        return;
      }
      if (version === requestVersion.current) {
        setData(body);
        setLastUpdatedAt(new Date());
        setAutoRefreshEnabled(true);
        if (telegramConfigToken.current !== bearerToken) {
          telegramConfigToken.current = bearerToken;
          try {
            const configResponse = await fetch("/api/v1/telegram/config", {
              headers: { Authorization: `Bearer ${bearerToken}` },
            });
            const configBody: unknown = await configResponse
              .json()
              .catch(() => null);
            if (configResponse.ok && isTelegramConfig(configBody)) {
              setTelegramAdminUserId(configBody.admin_user_id);
              setTelegramBotConfigured(configBody.bot_configured);
              setTelegramAgentConfigured(configBody.agent_configured);
              setTelegramMessage("");
            } else {
              setTelegramMessage("Configuration Telegram indisponible.");
            }
          } catch {
            setTelegramMessage("Configuration Telegram indisponible.");
          }
        }
      }
    } catch {
      if (version === requestVersion.current) {
        setError(
          "API injoignable. Vérifie le réseau privé et l’adresse du backend.",
        );
      }
    } finally {
      requestInFlight.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!autoRefreshEnabled || paused || !token.trim()) return;

    const timer = window.setInterval(() => {
      void refreshStatus(token.trim());
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [autoRefreshEnabled, paused, refreshStatus, token]);

  async function refresh(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const bearerToken = token.trim();
    if (!bearerToken) {
      requestVersion.current += 1;
      setData(null);
      setLastUpdatedAt(null);
      setAutoRefreshEnabled(false);
      setError("Saisis le jeton API pour charger l’état du serveur.");
      return;
    }

    await refreshStatus(bearerToken);
  }

  async function decideAction(
    alert: LogAlert,
    decision: "approve" | "reject",
  ) {
    const proposalId = alert.action?.proposal_id;
    if (!proposalId || !token.trim() || requestInFlight.current) return;

    requestInFlight.current = true;
    setLoading(true);
    setActionBusyProposalId(proposalId);
    setActionError("");
    setActionNotice("");

    try {
      const response = await fetch("/api/v1/actions/decide", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token.trim()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ proposal_id: proposalId, decision }),
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(
          errorText(
            response.status,
            isRecord(body) ? body.detail : undefined,
          ),
        );
      }
      if (
        !isRecord(body) ||
        typeof body.result !== "string" ||
        !Array.isArray(body.action_history)
      ) {
        throw new Error("La réponse de l’API ne contient pas le résultat attendu.");
      }
      const actionHistory = body.action_history.filter(isActionHistoryEntry);
      if (actionHistory.length !== body.action_history.length) {
        throw new Error("La réponse de l’API ne contient pas le résultat attendu.");
      }

      setActionNotice(body.result);
      setData((current) =>
        current
          ? {
              ...current,
              alerts: current.alerts?.filter(
                (item) => item.action?.proposal_id !== proposalId,
              ),
              action_history: actionHistory,
            }
          : current,
      );
    } catch (decisionError) {
      setActionError(
        decisionError instanceof Error
          ? decisionError.message
          : "Impossible d’enregistrer la décision.",
      );
    } finally {
      requestInFlight.current = false;
      setLoading(false);
      setActionBusyProposalId(null);
    }
  }

  async function saveTelegramConfiguration(
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault();
    const bearerToken = token.trim();
    if (!bearerToken || !/^[1-9][0-9]{0,19}$/.test(telegramAdminUserId)) {
      setTelegramMessage("Saisis un ID Telegram numérique valide.");
      return;
    }

    setTelegramSaving(true);
    setTelegramMessage("");
    try {
      const response = await fetch("/api/v1/telegram/config", {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bearerToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ admin_user_id: telegramAdminUserId }),
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok || !isTelegramConfig(body)) {
        throw new Error(
          errorText(
            response.status,
            isRecord(body) ? body.detail : undefined,
          ),
        );
      }
      setTelegramAdminUserId(body.admin_user_id);
      setTelegramBotConfigured(body.bot_configured);
      setTelegramAgentConfigured(body.agent_configured);
      setTelegramMessage("ID Telegram enregistré sur le backend.");
    } catch (saveError) {
      setTelegramMessage(
        saveError instanceof Error
          ? saveError.message
          : "Impossible d’enregistrer l’ID Telegram.",
      );
    } finally {
      setTelegramSaving(false);
    }
  }

  const metrics = data?.report.metrics;
  const cpu = asPercent(metrics?.cpu?.usage_percent);
  const memory = asPercent(metrics?.memory?.usage_percent);
  const partitions = metrics?.disk?.partitions;
  const diskValues = Array.isArray(partitions)
    ? partitions
        .map((partition) => asPercent(partition.usage_percent))
        .filter((value): value is number => value !== null)
    : [];
  const disk = diskValues.length > 0 ? Math.max(...diskValues) : null;

  const softwareTotal =
    data?.report.summary?.total_software ??
    data?.report.software_inventory?.total;
  const softwareAvailable =
    typeof softwareTotal === "number" && Number.isFinite(softwareTotal);

  const incidents = data?.analysis.incidents;
  const activeIncidents =
    typeof data?.analysis.summary?.active_incidents === "number"
      ? data.analysis.summary.active_incidents
      : Array.isArray(incidents)
        ? incidents.filter((incident) => incident.status === "active").length
        : null;

  const alertPriorityOrder: Record<AlertPriority, number> = {
    P1: 0,
    P2: 1,
    P3: 2,
    P4: 3,
  };
  const logAlerts = [...(data?.alerts ?? [])].sort(
    (first, second) =>
      alertPriorityOrder[alertPriority(first)] -
        alertPriorityOrder[alertPriority(second)] ||
      Date.parse(second.date) - Date.parse(first.date),
  );
  const chatAlert = logAlerts.find((alert) => alert.id === chatAlertId);
  const alertCounts = (["P1", "P2", "P3", "P4"] as const).map((priority) => ({
    priority,
    count: logAlerts.filter((alert) => alertPriority(alert) === priority).length,
  }));
  const systemSource = data?.report.sources?.system_collector?.status;
  const inventorySource = data?.report.sources?.software_inventory?.status;
  const isPartial = systemSource === "partial" || inventorySource === "partial";

  return (
    <div className="app-shell">
      <PageHeader title="NODEX · Vue d’ensemble" />

      <main className="dashboard">
        <section className="intro">
          <div>
            <p className="eyebrow">Surveillance du serveur</p>
            <h2>État du système</h2>
            <p className="intro__description">
              Les indicateurs ne s’affichent qu’après une réponse de l’API.
            </p>
          </div>
          <div className="source-badge" role="status">
            <span
              className={`source-badge__dot${data && !error ? " is-online" : ""}${error ? " is-error" : ""}`}
            />
            {error
              ? data
                ? "API indisponible · dernier état"
                : "API hors ligne"
              : data
                ? `API connectée · données ${data.simulation ? "simulées" : "réelles"}`
                : "En attente de l’API"}
          </div>
        </section>

        <form className="connection-card" onSubmit={refresh}>
          <label className="token-field">
            <span>Jeton API</span>
            <input
              type="password"
              value={token}
              onChange={(event) => {
                requestVersion.current += 1;
                setToken(event.target.value);
                setData(null);
                setLastUpdatedAt(null);
                setAutoRefreshEnabled(false);
                setPaused(false);
                setError("");
                setTelegramAdminUserId("");
                setTelegramBotConfigured(false);
                setTelegramAgentConfigured(false);
                setTelegramMessage("");
                telegramConfigToken.current = "";
              }}
              autoComplete="off"
              spellCheck={false}
              placeholder="Saisis ton jeton"
              aria-label="Jeton API"
            />
          </label>
          <button className="refresh-button" type="submit" disabled={loading}>
            {loading ? "Chargement…" : "Actualiser"}
          </button>
          {autoRefreshEnabled ? (
            <button
              className="pause-button"
              type="button"
              onClick={() => setPaused((current) => !current)}
            >
              {paused ? "Reprendre" : "Pause"}
            </button>
          ) : null}
        </form>

        {autoRefreshEnabled ? (
          <p className="updated-at" role="status">
            Actualisation automatique toutes les 10 secondes ·{" "}
            {paused ? "En pause" : "Active"}
          </p>
        ) : null}
        {error ? (
          <p className="notice notice--error" role="alert">
            {error}
          </p>
        ) : null}
        {data ? (
          <p className="updated-at" role="status">
            Dernière mise à jour : {formatUpdateTime(lastUpdatedAt)} · Collecte API :{" "}
            {formatTimestamp(data.timestamp)}
            {isPartial ? " · Collecte partielle signalée par l’API" : ""}
          </p>
        ) : null}

        <section className="metrics-grid" aria-label="Indicateurs du serveur">
          <MetricCard
            label="CPU"
            value={formatPercent(cpu)}
            detail={cpu === null ? "Mesure non fournie" : "Utilisation"}
          />
          <MetricCard
            label="RAM"
            value={formatPercent(memory)}
            detail={memory === null ? "Mesure non fournie" : "Utilisation"}
            accent="amber"
          />
          <MetricCard
            label="Disque"
            value={formatPercent(disk)}
            detail={
              disk === null
                ? "Mesure non fournie"
                : `Maximum sur ${diskValues.length} volume${diskValues.length === 1 ? "" : "s"}`
            }
            accent="amber"
          />
          <MetricCard
            label="Logiciels"
            value={softwareAvailable ? softwareTotal.toLocaleString("fr-FR") : "Indisponible"}
            detail={softwareAvailable ? "Inventoriés" : "Inventaire non fourni"}
          />
          <MetricCard
            label="Incidents actifs"
            value={activeIncidents === null ? "Indisponible" : activeIncidents.toLocaleString("fr-FR")}
            detail="Selon l’analyse NODEX"
            accent={activeIncidents ? "red" : "green"}
          />
        </section>

        <section className="priority-grid" aria-label="Alertes par priorité">
          {alertCounts.map(({ priority, count }) => (
            <article
              className={`priority-card priority-card--${priority.toLowerCase()}`}
              key={priority}
            >
              <span>{priority}</span>
              <strong>{data ? count : "—"}</strong>
            </article>
          ))}
        </section>

        <section className="incidents-panel" aria-labelledby="log-alerts-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Journaux · dernière heure</p>
              <h2 id="log-alerts-heading">Alertes</h2>
            </div>
            {data?.alerts ? (
              <span className="count-pill">
                {logAlerts.length} alerte{logAlerts.length === 1 ? "" : "s"}
              </span>
            ) : null}
          </div>
          {data?.alerts_error ? (
            <p className="notice notice--error" role="alert">
              {data.alerts_error}
            </p>
          ) : null}
          {!data ? (
            <p className="empty-state">
              Les alertes apparaîtront après une réponse valide de l’API.
            </p>
          ) : !data.alerts ? (
            <p className="empty-state">
              Cette version de l’API ne fournit pas encore les alertes de journald.
            </p>
          ) : logAlerts.length === 0 ? (
            data.alerts_error ? null : (
              <p className="empty-state">
                Aucune alerte détectée dans le journal de la dernière heure.
              </p>
            )
          ) : (
            <ul className="log-alert-list">
              {logAlerts.map((alert) => (
                <li
                  className={`log-alert log-alert--${alert.severity}`}
                  key={alert.id}
                >
                  <div className="log-alert__heading">
                    <span
                      className={`severity-badge severity-badge--${alert.severity}`}
                    >
                      {`${alertPriority(alert)} · ${severityLabel(alert.severity)}`}
                    </span>
                    <time className="log-alert__date" dateTime={alert.date}>
                      {formatTimestamp(alert.date)}
                    </time>
                    <span className="log-alert__count">
                      {alert.count} événement{alert.count === 1 ? "" : "s"}
                    </span>
                  </div>
                  <h3>{alert.title}</h3>
                  <p>
                    <strong>Preuve masquée :</strong> {alert.evidence}
                  </p>
                  <p>
                    <strong>Recommandation :</strong> {alert.recommendation}
                  </p>
                  <button
                    className="action-reject"
                    type="button"
                    onClick={() => {
                      setChatAlertId(alert.id);
                      setChatOpen(true);
                    }}
                  >
                    Discuter
                  </button>
                  {alert.action ? (
                    <div className="action-proposal">
                      <p className="action-proposal__command">
                        <strong>Commande autorisée :</strong>{" "}
                        <code>{alert.action.command}</code>
                      </p>
                      <div className="action-proposal__buttons">
                        <button
                          className="action-approve"
                          type="button"
                          disabled={loading}
                          onClick={() => void decideAction(alert, "approve")}
                        >
                          {actionBusyProposalId === alert.action.proposal_id
                            ? "Traitement…"
                            : "Valider"}
                        </button>
                        <button
                          className="action-reject"
                          type="button"
                          disabled={loading}
                          onClick={() => void decideAction(alert, "reject")}
                        >
                          Refuser
                        </button>
                      </div>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          {actionError ? (
            <p className="notice notice--error" role="alert">
              {actionError}
            </p>
          ) : null}
          {actionNotice ? (
            <p className="updated-at" role="status">
              {actionNotice}
            </p>
          ) : null}
          {data?.action_history && data.action_history.length > 0 ? (
            <div className="action-history">
              <h3>Historique des actions</h3>
              <ul>
                {data.action_history.map((entry, index) => (
                  <li key={`${entry.date}-${index}`}>
                    <span>{formatTimestamp(entry.date)}</span>
                    <strong>{actionDecisionLabel(entry.decision)}</strong>
                    <span>{entry.result}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </section>

        <section className="incidents-panel" aria-labelledby="incidents-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Analyse</p>
              <h2 id="incidents-heading">Incidents</h2>
            </div>
            {incidents ? (
              <span className="count-pill">{incidents.length} au total</span>
            ) : null}
          </div>
          {!incidents ? (
            <p className="empty-state">
              Les incidents seront affichés après une réponse valide de l’API.
            </p>
          ) : incidents.length === 0 ? (
            <p className="empty-state">Aucun incident rapporté par l’API.</p>
          ) : (
            <ul className="incident-list">
              {incidents.slice(0, 6).map((incident, index) => (
                <li
                  className="incident-row"
                  key={incident.id ?? `${incident.type ?? "incident"}-${index}`}
                >
                  <span
                    className={`incident-indicator incident-indicator--${incident.severity === "critical" ? "critical" : "normal"}`}
                    aria-hidden="true"
                  />
                  <span className="incident-row__name">
                    {incident.title ?? incident.type ?? "Intitulé non fourni"}
                  </span>
                  <span className="incident-row__status">
                    {incident.status === "active" ? "Actif" : incident.status ?? "Statut non fourni"}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section
          className="telegram-config"
          aria-labelledby="telegram-config-heading"
        >
          <div className="section-heading">
            <div>
              <p className="eyebrow">Notifications sécurisées</p>
              <h2 id="telegram-config-heading">Telegram</h2>
            </div>
            <span className="count-pill">
              Bot {telegramBotConfigured ? "configuré" : "non configuré"}
            </span>
          </div>
          <p>
            Le bot envoie les nouvelles alertes P1/P2. En message privé, envoie
            <code> /alertes </code> pour voir toutes les priorités, ou pose une
            question à l’agent. Les actions affichent Valider/Refuser et restent
            limitées aux commandes fixes.
          </p>
          <p className="updated-at">
            Le token du bot est lu depuis
            <code> NODEX_TELEGRAM_BOT_TOKEN </code>
            côté serveur; il n’est jamais renvoyé au navigateur. Agent :
            {" "}{telegramAgentConfigured ? "configuré" : "non configuré"}.
          </p>
          <form
            className="telegram-config__form"
            onSubmit={(event) => void saveTelegramConfiguration(event)}
          >
            <label className="token-field">
              <span>ID numérique Telegram de l’admin</span>
              <input
                type="text"
                inputMode="numeric"
                value={telegramAdminUserId}
                onChange={(event) =>
                  setTelegramAdminUserId(event.target.value)
                }
                placeholder="Ex. 123456789"
                autoComplete="off"
              />
            </label>
            <button
              className="refresh-button"
              type="submit"
              disabled={telegramSaving || !token.trim()}
            >
              {telegramSaving ? "Enregistrement…" : "Enregistrer l’ID"}
            </button>
          </form>
          {telegramMessage ? (
            <p className="updated-at" role="status">
              {telegramMessage}
            </p>
          ) : null}
        </section>
      </main>
      {chatOpen ? (
        <Assistant
          token={token.trim()}
          alertId={chatAlertId}
          alertTitle={chatAlert?.title}
          onClose={() => setChatOpen(false)}
        />
      ) : (
        <button
          className="chat-launcher"
          type="button"
          aria-label="Ouvrir l’assistant"
          onClick={() => {
            setChatAlertId(null);
            setChatOpen(true);
          }}
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            width="22"
            height="22"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <rect x="4" y="7" width="16" height="13" rx="4" />
            <path d="M9 7V5a3 3 0 0 1 6 0v2M8 13h.01M16 13h.01M9 17h6M2 12v3M22 12v3" />
          </svg>
        </button>
      )}
    </div>
  );
}
