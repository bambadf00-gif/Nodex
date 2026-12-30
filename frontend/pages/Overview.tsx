import { useCallback, useEffect, useRef, useState } from "react";
import { Assistant } from "../components/Assistant";
import { PageHeader } from "../components/PageHeader";
import {
  SettingsPanel,
  type RuntimeSettingsUpdate,
  type ServerSettings,
} from "../components/SettingsPanel";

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

type AgentAnalysis = {
  status: "pending" | "running" | "complete" | "unavailable";
  text: string;
  tools_used: string[];
};

type Investigation = {
  status: "in_progress" | "completed" | "failed";
  report: string;
  tools_used: string[];
};

type SshActionProposal = {
  proposal_id: string;
  action_type:
    | "ssh_terminate_session"
    | "ssh_block_ip"
    | "ssh_lock_password";
  label: string;
  target: string;
  warning?: string;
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
  agent_analysis?: AgentAnalysis;
  investigation?: Investigation;
  action?: {
    proposal_id: string;
    command: string;
  };
  ssh_actions?: SshActionProposal[];
  ssh_action_unavailable?: string[];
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
    (value.agent_analysis === undefined ||
      (isRecord(value.agent_analysis) &&
        (value.agent_analysis.status === "pending" ||
          value.agent_analysis.status === "running" ||
          value.agent_analysis.status === "complete" ||
          value.agent_analysis.status === "unavailable") &&
        typeof value.agent_analysis.text === "string" &&
        Array.isArray(value.agent_analysis.tools_used) &&
        value.agent_analysis.tools_used.every(
          (tool) => typeof tool === "string",
        ))) &&
    (value.investigation === undefined ||
      (isRecord(value.investigation) &&
        (value.investigation.status === "in_progress" ||
          value.investigation.status === "completed" ||
          value.investigation.status === "failed") &&
        typeof value.investigation.report === "string" &&
        Array.isArray(value.investigation.tools_used) &&
        value.investigation.tools_used.every(
          (tool) => typeof tool === "string",
        ))) &&
    (value.priority === undefined ||
      value.priority === "P1" ||
      value.priority === "P2" ||
      value.priority === "P3" ||
      value.priority === "P4") &&
    (value.action === undefined ||
      (isRecord(value.action) &&
        typeof value.action.proposal_id === "string" &&
        typeof value.action.command === "string")) &&
    (value.ssh_actions === undefined ||
      (Array.isArray(value.ssh_actions) &&
        value.ssh_actions.every(
          (action) =>
            isRecord(action) &&
            typeof action.proposal_id === "string" &&
            (action.action_type === "ssh_terminate_session" ||
              action.action_type === "ssh_block_ip" ||
              action.action_type === "ssh_lock_password") &&
            typeof action.label === "string" &&
            typeof action.target === "string" &&
            (action.warning === undefined ||
              typeof action.warning === "string"),
        ))) &&
    (value.ssh_action_unavailable === undefined ||
      (Array.isArray(value.ssh_action_unavailable) &&
        value.ssh_action_unavailable.every(
          (message) => typeof message === "string",
        )))
  );
}

function isServerSettings(value: unknown): value is ServerSettings {
  return (
    isRecord(value) &&
    typeof value.llm_base_url === "string" &&
    (value.llm_provider === "gemini" || value.llm_provider === "groq") &&
    isRecord(value.llm_models) &&
    Array.isArray(value.llm_models.gemini) &&
    value.llm_models.gemini.every((model) => typeof model === "string") &&
    Array.isArray(value.llm_models.groq) &&
    value.llm_models.groq.every((model) => typeof model === "string") &&
    typeof value.llm_model === "string" &&
    typeof value.llm_api_key_configured === "boolean" &&
    typeof value.llm_api_key_count === "number" &&
    isRecord(value.llm_api_key_counts) &&
    typeof value.llm_api_key_counts.gemini === "number" &&
    typeof value.llm_api_key_counts.groq === "number" &&
    typeof value.telegram_bot_token_configured === "boolean" &&
    typeof value.telegram_admin_user_id === "string" &&
    typeof value.agent_configured === "boolean"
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
  const [activeTab, setActiveTab] = useState<"overview" | "settings">(
    "overview",
  );
  const [token, setToken] = useState("");
  const autoConnectSavedToken = useRef(false);
  const [data, setData] = useState<StatusPayload | null>(null);
  const [settings, setSettings] = useState<ServerSettings | null>(null);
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
  const [investigationBusyAlertId, setInvestigationBusyAlertId] = useState<
    string | null
  >(null);
  const [investigationError, setInvestigationError] = useState<{
    alertId: string;
    message: string;
  } | null>(null);
  const [chatOpen, setChatOpen] = useState(false);
  const [chatAlertId, setChatAlertId] = useState<string | null>(null);
  const [selectedPriority, setSelectedPriority] =
    useState<AlertPriority | null>(null);
  const [alertPage, setAlertPage] = useState(0);
  const [settingsSaving, setSettingsSaving] = useState(false);
  const [settingsMessage, setSettingsMessage] = useState("");
  const [settingsError, setSettingsError] = useState("");
  const requestInFlight = useRef(false);
  const requestVersion = useRef(0);
  const telegramConfigToken = useRef("");

  useEffect(() => {
    try {
      const savedToken = window.localStorage.getItem("nodex_api_token");
      if (savedToken) {
        autoConnectSavedToken.current = true;
        setToken(savedToken);
      }
    } catch {
      setSettingsError(
        "Impossible de lire le jeton mémorisé dans le navigateur.",
      );
    }
  }, []);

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
            const configResponse = await fetch("/api/v1/settings", {
              headers: { Authorization: `Bearer ${bearerToken}` },
            });
            const configBody: unknown = await configResponse
              .json()
              .catch(() => null);
            if (configResponse.ok && isServerSettings(configBody)) {
              setSettings(configBody);
              setSettingsError("");
            } else {
              setSettingsError("Impossible de charger les paramètres serveur.");
            }
          } catch {
            setSettingsError("Impossible de charger les paramètres serveur.");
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
    if (!autoConnectSavedToken.current || !token.trim()) return;
    autoConnectSavedToken.current = false;
    void refreshStatus(token.trim());
  }, [refreshStatus, token]);

  useEffect(() => {
    if (!autoRefreshEnabled || paused || !token.trim()) return;

    const timer = window.setInterval(() => {
      void refreshStatus(token.trim());
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [autoRefreshEnabled, paused, refreshStatus, token]);

  async function connectToApi() {
    const bearerToken = token.trim();
    if (!bearerToken) {
      requestVersion.current += 1;
      setData(null);
      setSettings(null);
      setLastUpdatedAt(null);
      setAutoRefreshEnabled(false);
      setError("Saisis le jeton API pour charger l’état du serveur.");
      return;
    }

    await refreshStatus(bearerToken);
  }

  async function startInvestigation(alert: LogAlert) {
    if (!token.trim() || investigationBusyAlertId) return;

    setInvestigationBusyAlertId(alert.id);
    setInvestigationError(null);
    try {
      const response = await fetch("/api/v1/investigations", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token.trim()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ alert_id: alert.id, date: alert.date }),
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
        !isRecord(body.investigation) ||
        (body.investigation.status !== "in_progress" &&
          body.investigation.status !== "completed" &&
          body.investigation.status !== "failed") ||
        typeof body.investigation.report !== "string" ||
        !Array.isArray(body.investigation.tools_used) ||
        !body.investigation.tools_used.every(
          (tool) => typeof tool === "string",
        )
      ) {
        throw new Error("La réponse de l’API ne contient pas l’enquête attendue.");
      }
      const investigation: Investigation = {
        status: body.investigation.status,
        report: body.investigation.report,
        tools_used: body.investigation.tools_used,
      };
      setData((current) =>
        current
          ? {
              ...current,
              alerts: current.alerts?.map((item) =>
                item.id === alert.id && item.date === alert.date
                  ? { ...item, investigation }
                  : item,
              ),
            }
          : current,
      );
    } catch (requestError) {
      setInvestigationError({
        alertId: alert.id,
        message:
          requestError instanceof Error
            ? requestError.message
            : "Impossible de démarrer l’enquête.",
      });
    } finally {
      setInvestigationBusyAlertId(null);
    }
  }

  async function decideAction(
    alert: LogAlert,
    decision: "approve" | "reject",
    requestedProposalId?: string,
  ) {
    const proposalId = requestedProposalId ?? alert.action?.proposal_id;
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
              alerts: current.alerts?.flatMap((item) => {
                if (item.action?.proposal_id === proposalId) return [];
                if (
                  !item.ssh_actions?.some(
                    (action) => action.proposal_id === proposalId,
                  )
                ) {
                  return [item];
                }
                return [
                  {
                    ...item,
                    ssh_actions: item.ssh_actions.filter(
                      (action) => action.proposal_id !== proposalId,
                    ),
                  },
                ];
              }),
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

  async function saveRuntimeSettings(
    payload: RuntimeSettingsUpdate,
  ): Promise<boolean> {
    const bearerToken = token.trim();
    if (!bearerToken) {
      setSettingsError("Saisis le jeton API NODEX avant d’enregistrer.");
      return false;
    }

    setSettingsSaving(true);
    setSettingsError("");
    setSettingsMessage("");
    try {
      const response = await fetch("/api/v1/settings", {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bearerToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok || !isServerSettings(body)) {
        throw new Error(
          errorText(
            response.status,
            isRecord(body) ? body.detail : undefined,
          ),
        );
      }
      setSettings(body);
      setSettingsMessage(
        "Paramètres enregistrés dans SQLite sur le serveur.",
      );
      return true;
    } catch (saveError) {
      setSettingsError(
        saveError instanceof Error
          ? saveError.message
          : "Impossible d’enregistrer les paramètres.",
      );
      return false;
    } finally {
      setSettingsSaving(false);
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
  const filteredAlerts = selectedPriority
    ? logAlerts.filter((alert) => alertPriority(alert) === selectedPriority)
    : logAlerts;
  const alertsPerPage = 6;
  const alertPageCount = Math.ceil(filteredAlerts.length / alertsPerPage);
  const currentAlertPage = Math.min(alertPage, Math.max(0, alertPageCount - 1));
  const pageAlerts = filteredAlerts.slice(
    currentAlertPage * alertsPerPage,
    (currentAlertPage + 1) * alertsPerPage,
  );
  const firstVisibleAlert = currentAlertPage * alertsPerPage + 1;
  const lastVisibleAlert = Math.min(
    (currentAlertPage + 1) * alertsPerPage,
    filteredAlerts.length,
  );
  const systemSource = data?.report.sources?.system_collector?.status;
  const inventorySource = data?.report.sources?.software_inventory?.status;
  const isPartial = systemSource === "partial" || inventorySource === "partial";

  return (
    <div className="app-shell">
      <aside className="app-sidebar">
        <div className="app-brand">
          <span>Nodex</span>
        </div>
        <nav className="app-nav" aria-label="Navigation principale">
          <button
            className={activeTab === "overview" ? "is-active" : ""}
            type="button"
            aria-current={activeTab === "overview" ? "page" : undefined}
            onClick={() => setActiveTab("overview")}
          >
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              width="19"
              height="19"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
            >
              <rect x="3" y="3" width="8" height="8" rx="2" />
              <rect x="13" y="3" width="8" height="5" rx="2" />
              <rect x="13" y="10" width="8" height="11" rx="2" />
              <rect x="3" y="13" width="8" height="8" rx="2" />
            </svg>
            <span>Vue d’ensemble</span>
          </button>
          <button
            className={activeTab === "settings" ? "is-active" : ""}
            type="button"
            aria-current={activeTab === "settings" ? "page" : undefined}
            onClick={() => setActiveTab("settings")}
          >
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              width="19"
              height="19"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
            >
              <circle cx="12" cy="12" r="3" />
              <path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.8 1l-.3 1.8h-2.8l-.3-1.8a8 8 0 0 1-1.8-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.8-1l.3-1.8h2.8l.3 1.8a8 8 0 0 1 1.8 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 2Z" />
            </svg>
            <span>Paramètres</span>
          </button>
        </nav>
        <div className="app-sidebar__status">
          <span className={`source-badge__dot${data && !error ? " is-online" : ""}${error ? " is-error" : ""}`} />
          <span>{data && !error ? "Serveur connecté" : "Serveur hors ligne"}</span>
        </div>
      </aside>

      <div className="app-content">
        <PageHeader
          title={
            activeTab === "overview"
              ? "Vue d’ensemble"
              : "Paramètres"
          }
        />
        {activeTab === "settings" ? (
          <SettingsPanel
            apiToken={token}
            settings={settings}
            saving={settingsSaving}
            message={settingsMessage}
            error={settingsError || error}
            onApiTokenChange={(value) => {
              requestVersion.current += 1;
              setToken(value);
              setSettingsError("");
              try {
                if (value) {
                  window.localStorage.setItem("nodex_api_token", value);
                } else {
                  window.localStorage.removeItem("nodex_api_token");
                }
              } catch {
                setSettingsError(
                  "Impossible de mémoriser le jeton dans le navigateur.",
                );
              }
              setData(null);
              setSettings(null);
              setLastUpdatedAt(null);
              setAutoRefreshEnabled(false);
              setPaused(false);
              setError("");
              setSettingsMessage("");
              telegramConfigToken.current = "";
            }}
            onConnect={() => void connectToApi()}
            onSave={saveRuntimeSettings}
          />
        ) : (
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

        <div className="overview-refresh-controls">
          <button
            className="refresh-button"
            type="button"
            onClick={() => void connectToApi()}
            disabled={loading || !token.trim()}
          >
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
          {!token.trim() ? (
            <button
              className="settings-link"
              type="button"
              onClick={() => setActiveTab("settings")}
            >
              Configurer la connexion
            </button>
          ) : null}
        </div>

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
            <button
              aria-label={`Filtrer les alertes ${priority}`}
              aria-pressed={selectedPriority === priority}
              className={`priority-card priority-card--${priority.toLowerCase()}${selectedPriority === priority ? " is-active" : ""}`}
              key={priority}
              onClick={() => {
                setSelectedPriority((current) =>
                  current === priority ? null : priority,
                );
                setAlertPage(0);
              }}
              type="button"
            >
              <span>{priority}</span>
              <strong>{data ? count : "—"}</strong>
            </button>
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
                {filteredAlerts.length} alerte
                {filteredAlerts.length === 1 ? "" : "s"}
                {selectedPriority ? ` · ${selectedPriority}` : ""}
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
          ) : filteredAlerts.length === 0 ? (
            data.alerts_error ? null : (
              <p className="empty-state">
                {selectedPriority
                  ? `Aucune alerte ${selectedPriority} détectée dans le journal de la dernière heure.`
                  : "Aucune alerte détectée dans le journal de la dernière heure."}
              </p>
            )
          ) : (
            <ul className="log-alert-list">
              {pageAlerts.map((alert) => (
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
                  {alert.investigation ? (
                    <section className="log-alert__analysis">
                      <strong>
                        Enquête :{" "}
                        {alert.investigation.status === "in_progress"
                          ? "En cours"
                          : alert.investigation.status === "completed"
                            ? "Terminée"
                            : "Échec"}
                      </strong>
                      <span>
                        Outils utilisés :{" "}
                        {alert.investigation.tools_used.length > 0
                          ? alert.investigation.tools_used.join(", ")
                          : "aucun"}
                      </span>
                      {alert.investigation.report ? (
                        <pre className="log-alert__investigation-report">
                          {alert.investigation.report}
                        </pre>
                      ) : null}
                    </section>
                  ) : null}
                  <button
                    className="action-reject"
                    type="button"
                    disabled={
                      investigationBusyAlertId !== null ||
                      alert.investigation?.status === "in_progress" ||
                      alert.investigation?.status === "completed"
                    }
                    onClick={() => void startInvestigation(alert)}
                  >
                    {investigationBusyAlertId === alert.id
                      ? "En cours…"
                      : alert.investigation?.status === "failed"
                        ? "Réessayer l’enquête"
                        : "Enquêter"}
                  </button>
                  {investigationError?.alertId === alert.id ? (
                    <p className="notice notice--error" role="alert">
                      {investigationError.message}
                    </p>
                  ) : null}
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
                  {alert.ssh_actions?.map((action) => (
                    <div className="action-proposal" key={action.proposal_id}>
                      <p className="action-proposal__command">
                        <strong>{action.label} :</strong> {action.target}
                      </p>
                      {action.warning ? (
                        <p className="notice">{action.warning}</p>
                      ) : null}
                      <div className="action-proposal__buttons">
                        <button
                          className="action-approve"
                          type="button"
                          disabled={loading}
                          onClick={() =>
                            void decideAction(
                              alert,
                              "approve",
                              action.proposal_id,
                            )
                          }
                        >
                          {actionBusyProposalId === action.proposal_id
                            ? "Traitement…"
                            : "Valider"}
                        </button>
                        <button
                          className="action-reject"
                          type="button"
                          disabled={loading}
                          onClick={() =>
                            void decideAction(
                              alert,
                              "reject",
                              action.proposal_id,
                            )
                          }
                        >
                          Refuser
                        </button>
                      </div>
                    </div>
                  ))}
                  {alert.ssh_action_unavailable?.map((message) => (
                    <p className="notice" key={message}>
                      Action non disponible : {message}
                    </p>
                  ))}
                </li>
              ))}
            </ul>
          )}
          {filteredAlerts.length > 0 ? (
            <nav className="alert-pagination" aria-label="Pages des alertes">
              <span>
                {firstVisibleAlert}–{lastVisibleAlert} sur {filteredAlerts.length}
              </span>
              <div>
                <button
                  type="button"
                  disabled={currentAlertPage === 0}
                  onClick={() => setAlertPage(currentAlertPage - 1)}
                >
                  Précédent
                </button>
                <button
                  type="button"
                  disabled={currentAlertPage >= alertPageCount - 1}
                  onClick={() => setAlertPage(currentAlertPage + 1)}
                >
                  Suivant
                </button>
              </div>
            </nav>
          ) : null}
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

      </main>
        )}
      </div>
      {chatOpen ? (
        <Assistant
          token={token.trim()}
          alertId={chatAlertId}
          alertTitle={chatAlert?.title}
          onClose={() => setChatOpen(false)}
          onActionCompleted={() => void refreshStatus(token.trim())}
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
