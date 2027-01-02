import "@fontsource/manrope/latin-400.css";
import "@fontsource/manrope/latin-500.css";
import "@fontsource/manrope/latin-600.css";
import "@fontsource/manrope/latin-700.css";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Assistant } from "../components/Assistant";
import { AuthLanding } from "../components/AuthLanding";
import {
  ObservabilityPanel,
  isObservabilityPayload,
  type ObservabilityPayload,
} from "../components/ObservabilityPanel";
import {
  decideAction as decideActionRequest,
  downloadReport as downloadReportRequest,
  getAuthStatus,
  getObservability,
  getSettings,
  getReports,
  getStatus,
  saveSettings,
  startInvestigation as startInvestigationRequest,
  testReport as testReportRequest,
  loginAuth,
  logoutAuth,
  registerAuth,
} from "../src/api";
import {
  SettingsPanel,
  type RuntimeSettingsUpdate,
  type ServerSettings,
  type ReportInfo,
} from "../components/SettingsPanel";

const nodexLogo = new URL("../asssets/nodex-logo.svg", import.meta.url).href;
const assistantLogo = new URL(
  "../asssets/nodex-assistant.svg",
  import.meta.url,
).href;

type UsageMetric = {
  usage_percent?: number | null;
};

type Partition = {
  device?: string;
  filesystem?: string;
  mountpoint?: string;
  usage_percent?: number | null;
  total_bytes?: number | null;
  used_bytes?: number | null;
  free_bytes?: number | null;
};

type ProcessEntry = {
  pid: number;
  name: string;
  cpu_percent: number;
  memory_percent: number;
};

type SoftwareEntry = {
  name?: string | null;
  version?: string | null;
  manager?: string | null;
  package_id?: string | null;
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
      processes?: ProcessEntry[];
    } | null;
    software_inventory?: {
      total?: number | null;
      by_manager?: Record<string, number>;
      software?: SoftwareEntry[];
    } | null;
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

type DashboardTab =
  | "overview"
  | "resources"
  | "observability"
  | "settings";
type Theme = "dark" | "light";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isProcessEntry(value: unknown): value is ProcessEntry {
  return (
    isRecord(value) &&
    typeof value.pid === "number" &&
    typeof value.name === "string" &&
    typeof value.cpu_percent === "number" &&
    typeof value.memory_percent === "number"
  );
}

function isSoftwareEntry(value: unknown): value is SoftwareEntry {
  return (
    isRecord(value) &&
    (value.name === undefined ||
      value.name === null ||
      typeof value.name === "string") &&
    (value.version === undefined ||
      value.version === null ||
      typeof value.version === "string") &&
    (value.manager === undefined ||
      value.manager === null ||
      typeof value.manager === "string") &&
    (value.package_id === undefined ||
      value.package_id === null ||
      typeof value.package_id === "string")
  );
}

function isPartition(value: unknown): value is Partition {
  return (
    isRecord(value) &&
    (value.mountpoint === undefined || typeof value.mountpoint === "string") &&
    (value.filesystem === undefined || typeof value.filesystem === "string") &&
    (value.usage_percent === undefined ||
      value.usage_percent === null ||
      typeof value.usage_percent === "number") &&
    (value.total_bytes === undefined ||
      value.total_bytes === null ||
      typeof value.total_bytes === "number") &&
    (value.free_bytes === undefined ||
      value.free_bytes === null ||
      typeof value.free_bytes === "number")
  );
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
    typeof value.email_recipient === "string" &&
    typeof value.daily_report_enabled === "boolean" &&
    typeof value.daily_report_time === "string" &&
    typeof value.agent_configured === "boolean"
  );
}

function isReportInfo(value: unknown): value is ReportInfo {
  return (
    isRecord(value) &&
    typeof value.date === "string" &&
    typeof value.filename === "string" &&
    typeof value.created_at === "string"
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

function formatBytes(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return "Indisponible";
  }
  if (value < 1024) return `${value} o`;
  const units = ["Ko", "Mo", "Go", "To"];
  let amount = value / 1024;
  let unitIndex = 0;
  while (amount >= 1024 && unitIndex < units.length - 1) {
    amount /= 1024;
    unitIndex += 1;
  }
  return `${amount.toLocaleString("fr-FR", {
    maximumFractionDigits: 1,
  })} ${units[unitIndex]}`;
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

function formatLocalTime(value: string | undefined): string {
  if (!value) return "heure inconnue";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "heure inconnue";
  return new Intl.DateTimeFormat("fr-FR", {
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

function formatUpdateTime(value: Date | null): string {
  if (!value) return "En attente";
  return new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(value);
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

function localHourKey(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("fr-FR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
  }).format(date);
}

function reportSummary(report: string): string[] {
  return report
    .replace(/\r/g, "")
    .split("\n")
    .map((line) => line.trim().replace(/^#{1,6}\s*/, "").replace(/^[>*\-]+\s*/, "").replace(/\*\*/g, "").replace(/_/g, ""))
    .filter(Boolean)
    .slice(0, 3);
}

function countActionErrors(result: string): number | null {
  const match = /(\d+)\s+(?:erreur(?:s)?|errors?)\b/i.exec(result);
  if (!match) return null;
  const count = Number(match[1]);
  return Number.isFinite(count) ? count : null;
}

function SafeReportText({ text }: { text: string }) {
  const blocks = text.replace(/\r/g, "").split("\n");
  const inline = (line: string) =>
    line
      .split(/(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)/g)
      .filter(Boolean)
      .map((part, index) => {
        if (part.startsWith("**") && part.endsWith("**")) {
          return <strong key={index}>{part.slice(2, -2)}</strong>;
        }
        if (part.startsWith("*") && part.endsWith("*")) {
          return <em key={index}>{part.slice(1, -1)}</em>;
        }
        if (part.startsWith("`") && part.endsWith("`")) {
          return <code key={index}>{part.slice(1, -1)}</code>;
        }
        return <span key={index}>{part}</span>;
      });

  return (
    <div className="investigation-report">
      {blocks.map((line, index) => {
        const trimmed = line.trim();
        if (!trimmed) return null;
        const heading = /^#{1,6}\s*(.+)$/.exec(trimmed);
        if (heading) return <h4 key={index}>{inline(heading[1])}</h4>;
        const bullet = /^[-*]\s+(.+)$/.exec(trimmed);
        if (bullet) return <p className="investigation-report__bullet" key={index}>{inline(bullet[1])}</p>;
        return <p key={index}>{inline(trimmed)}</p>;
      })}
    </div>
  );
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
  const [activeTab, setActiveTab] = useState<DashboardTab>("overview");
  const [theme, setTheme] = useState<Theme>(() => {
    const systemTheme = () =>
      window.matchMedia("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark";
    try {
      const savedTheme = window.localStorage.getItem("nodex_theme");
      if (savedTheme === "light" || savedTheme === "dark") return savedTheme;
      return systemTheme();
    } catch {
      return systemTheme();
    }
  });
  const [token, setToken] = useState("");
  const [authChecked, setAuthChecked] = useState(false);
  const [accountExists, setAccountExists] = useState(true);
  const [data, setData] = useState<StatusPayload | null>(null);
  const [settings, setSettings] = useState<ServerSettings | null>(null);
  const [observability, setObservability] =
    useState<ObservabilityPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [autoRefreshEnabled, setAutoRefreshEnabled] = useState(false);
  const [paused, setPaused] = useState(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [actionBusyProposalId, setActionBusyProposalId] = useState<
    string | null
  >(null);
  const [actionError, setActionError] = useState("");
  const [actionResults, setActionResults] = useState<
    Record<
      string,
      { status: string; date: string; decision: string; result: string }
    >
  >({});
  const [expandedReportAlertId, setExpandedReportAlertId] = useState<
    string | null
  >(null);
  const [investigationBusyAlertId, setInvestigationBusyAlertId] = useState<
    string | null
  >(null);
  const [investigationError, setInvestigationError] = useState<{
    alertId: string;
    message: string;
  } | null>(null);
  const [chatOpen, setChatOpen] = useState(
    () =>
      typeof window !== "undefined" &&
      window.matchMedia("(min-width: 1180px)").matches,
  );
  const [resourcesChatOpen, setResourcesChatOpen] = useState(false);
  const [settingsChatOpen, setSettingsChatOpen] = useState(false);
  const [chatAlertId, setChatAlertId] = useState<string | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [settingsSaving, setSettingsSaving] = useState(false);
  const [settingsMessage, setSettingsMessage] = useState("");
  const [settingsError, setSettingsError] = useState("");
  const [softwareFilter, setSoftwareFilter] = useState("");
  const [softwarePage, setSoftwarePage] = useState(0);
  const assistantOpen =
    activeTab === "resources"
      ? resourcesChatOpen
      : activeTab === "settings"
        ? settingsChatOpen
        : chatOpen;
  const setActiveAssistantOpen = useCallback(
    (open: boolean) => {
      if (activeTab === "resources") {
        setResourcesChatOpen(open);
      } else if (activeTab === "settings") {
        setSettingsChatOpen(open);
      } else {
        setChatOpen(open);
      }
    },
    [activeTab],
  );
  const requestInFlight = useRef(false);
  const requestVersion = useRef(0);
  const telegramConfigToken = useRef("");

  useEffect(() => {
    try {
      window.localStorage.setItem("nodex_theme", theme);
    } catch {
      setSettingsError("Impossible de mémoriser le thème dans le navigateur.");
    }
  }, [theme]);

  const refreshStatus = useCallback(async (bearerToken: string) => {
    if (requestInFlight.current) return;
    requestInFlight.current = true;
    const version = requestVersion.current;
    setLoading(true);
    setError("");

    try {
      const { response, body } = await getStatus(bearerToken);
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
            const { response: configResponse, body: configBody } =
              await getSettings(bearerToken);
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
    void (async () => {
      const { response, body } = await getAuthStatus();
      if (
        response.ok &&
        isRecord(body) &&
        body.authenticated === true
      ) {
        setToken("session");
        await refreshStatus("session");
      } else {
        setToken("");
      }
      if (response.ok && isRecord(body)) {
        setAccountExists(body.account_exists === true);
      }
      setAuthChecked(true);
    })();
  }, [refreshStatus]);

  useEffect(() => {
    if (activeTab !== "observability" || !token.trim()) return;
    let cancelled = false;
    const load = async () => {
      const { response, body } = await getObservability(token.trim());
      if (
        !cancelled &&
        response.ok &&
        isObservabilityPayload(body)
      ) {
        setObservability(body);
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), 10_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTab, token]);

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
      setError("Connexion requise pour charger l’état du serveur.");
      return;
    }

    await refreshStatus(bearerToken);
  }

  async function authenticate(
    mode: "login" | "register",
    email: string,
    password: string,
  ): Promise<boolean> {
    const { response } = mode === "register"
      ? await registerAuth(email, password)
      : await loginAuth(email, password);
    if (!response.ok) return false;
    setToken("session");
    await refreshStatus("session");
    return true;
  }

  async function logout(): Promise<void> {
    await logoutAuth();
    setToken("");
    setData(null);
    setSettings(null);
    setAutoRefreshEnabled(false);
  }

  async function startInvestigation(alert: LogAlert) {
    if (!token.trim() || investigationBusyAlertId) return;

    setInvestigationBusyAlertId(alert.id);
    setInvestigationError(null);
    try {
      const { response, body } = await startInvestigationRequest(
        token.trim(),
        alert.id,
        alert.date,
      );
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
    if (
      decision === "approve" &&
      !window.confirm(
        "Cette action peut interrompre ou bloquer un accès au serveur. Veux-tu vraiment la valider ?",
      )
    ) {
      return;
    }

    requestInFlight.current = true;
    setLoading(true);
    setActionBusyProposalId(proposalId);
    setActionError("");

    try {
      const { response, body } = await decideActionRequest(
        token.trim(),
        proposalId,
        decision,
      );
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
        !Array.isArray(body.action_history) ||
        typeof body.status !== "string" ||
        typeof body.date !== "string" ||
        typeof body.decision !== "string"
      ) {
        throw new Error("La réponse de l’API ne contient pas le résultat attendu.");
      }
      const actionHistory = body.action_history.filter(isActionHistoryEntry);
      if (actionHistory.length !== body.action_history.length) {
        throw new Error("La réponse de l’API ne contient pas le résultat attendu.");
      }

      setActionResults((current) => ({
        ...current,
        [alert.id]: {
          status: body.status as string,
          date: body.date as string,
          decision: body.decision as string,
          result: body.result as string,
        },
      }));
      setData((current) =>
        current
          ? {
              ...current,
              alerts: current.alerts?.flatMap((item) => {
                if (item.action?.proposal_id === proposalId) {
                  return [{ ...item, action: undefined }];
                }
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
      setSettingsError("Connexion requise avant d’enregistrer.");
      return false;
    }

    setSettingsSaving(true);
    setSettingsError("");
    setSettingsMessage("");
    try {
      const { response, body } = await saveSettings(
        bearerToken,
        payload,
      );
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

  const loadReports = useCallback(async (): Promise<ReportInfo[]> => {
    const bearerToken = token.trim();
    if (!bearerToken) return [];
    const { response, body } = await getReports(bearerToken);
    if (!response.ok || !isRecord(body) || !Array.isArray(body.reports)) {
      throw new Error("Impossible de charger les rapports.");
    }
    return body.reports.filter(isReportInfo);
  }, [token]);

  const testDailyReport = useCallback(async (): Promise<boolean> => {
    const bearerToken = token.trim();
    if (!bearerToken) return false;
    const { response } = await testReportRequest(bearerToken);
    return response.ok;
  }, [token]);

  const downloadDailyReport = useCallback(
    async (reportDate: string): Promise<void> => {
      const blob = await downloadReportRequest(token, reportDate);
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `nodex-rapport-${reportDate}.pdf`;
      anchor.click();
      window.URL.revokeObjectURL(url);
    },
    [token],
  );

  const metrics = data?.report.metrics;
  const cpu = asPercent(metrics?.cpu?.usage_percent);
  const memory = asPercent(metrics?.memory?.usage_percent);
  const partitions = metrics?.disk?.partitions;
  const diskValues = Array.isArray(partitions)
    ? partitions
        .filter(isPartition)
        .map((partition) => asPercent(partition.usage_percent))
        .filter((value): value is number => value !== null)
    : [];
  const disk = diskValues.length > 0 ? Math.max(...diskValues) : null;
  const diskPartitions = Array.isArray(partitions)
    ? partitions.filter(isPartition)
    : [];
  const processItems = Array.isArray(metrics?.processes)
    ? metrics.processes.filter(isProcessEntry)
    : [];
  const topProcesses = [...processItems]
    .sort((first, second) => second.cpu_percent - first.cpu_percent)
    .slice(0, 10);

  const softwareInventory = data?.report.software_inventory;
  const softwareTotal =
    data?.report.summary?.total_software ??
    softwareInventory?.total;
  const softwareAvailable =
    typeof softwareTotal === "number" && Number.isFinite(softwareTotal);
  const softwareItems = Array.isArray(softwareInventory?.software)
    ? softwareInventory.software.filter(isSoftwareEntry)
    : [];
  const filteredSoftware = softwareItems
    .filter((item) => {
      const search = softwareFilter.trim().toLocaleLowerCase("fr-FR");
      if (!search) return true;
      return [item.name, item.package_id, item.version, item.manager]
        .filter((value): value is string => typeof value === "string")
        .some((value) => value.toLocaleLowerCase("fr-FR").includes(search));
    })
    .sort((first, second) =>
      (first.name ?? first.package_id ?? "").localeCompare(
        second.name ?? second.package_id ?? "",
        "fr-FR",
      ),
    );
  const softwarePageSize = 6;
  const softwarePageCount = Math.ceil(filteredSoftware.length / softwarePageSize);
  const currentSoftwarePage = Math.min(
    softwarePage,
    Math.max(0, softwarePageCount - 1),
  );
  const pageSoftware = filteredSoftware.slice(
    currentSoftwarePage * softwarePageSize,
    (currentSoftwarePage + 1) * softwarePageSize,
  );
  const softwareManagers = Object.entries(softwareInventory?.by_manager ?? {})
    .filter((entry): entry is [string, number] => typeof entry[1] === "number")
    .sort((first, second) => second[1] - first[1]);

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
  const logAlerts = useMemo(() => {
    const grouped = new Map<string, LogAlert>();
    for (const alert of data?.alerts ?? []) {
      const key = [
        alert.title.trim().toLocaleLowerCase("fr-FR"),
        alert.evidence.trim(),
        localHourKey(alert.date),
      ].join("|");
      const existing = grouped.get(key);
      if (!existing) {
        grouped.set(key, { ...alert, count: alert.count });
        continue;
      }

      const investigationStatusRank = {
        failed: 1,
        in_progress: 2,
        completed: 3,
      };
      const firstInvestigation = existing.investigation;
      const secondInvestigation = alert.investigation;
      const investigation =
        firstInvestigation && secondInvestigation
          ? investigationStatusRank[firstInvestigation.status] >=
            investigationStatusRank[secondInvestigation.status]
            ? firstInvestigation
            : secondInvestigation
          : firstInvestigation ?? secondInvestigation;

      grouped.set(key, {
        ...existing,
        count: existing.count + alert.count,
        investigation,
        action: existing.action ?? alert.action,
        ssh_actions: [
          ...new Map(
            [...(existing.ssh_actions ?? []), ...(alert.ssh_actions ?? [])].map(
              (action) => [action.proposal_id, action],
            ),
          ).values(),
        ],
        ssh_action_unavailable: [
          ...new Set([
            ...(existing.ssh_action_unavailable ?? []),
            ...(alert.ssh_action_unavailable ?? []),
          ]),
        ],
      });
    }
    return [...grouped.values()].sort(
      (first, second) =>
        alertPriorityOrder[alertPriority(first)] -
          alertPriorityOrder[alertPriority(second)] ||
        Date.parse(second.date) - Date.parse(first.date),
    );
  }, [data?.alerts]);
  const alertCounts = (["P1", "P2", "P3", "P4"] as const).map((priority) => ({
    priority,
    count: logAlerts.filter((alert) => alertPriority(alert) === priority).length,
  }));
  const p1Count = alertCounts.find((item) => item.priority === "P1")?.count ?? 0;
  const p2Count = alertCounts.find((item) => item.priority === "P2")?.count ?? 0;
  const selectedAlert =
    logAlerts.find((alert) => alert.id === selectedAlertId) ??
    logAlerts[0] ??
    null;
  const chatAlert =
    logAlerts.find((alert) => alert.id === chatAlertId) ??
    (assistantOpen ? selectedAlert : null);
  const systemSource = data?.report.sources?.system_collector?.status;
  const inventorySource = data?.report.sources?.software_inventory?.status;
  const isPartial = systemSource === "partial" || inventorySource === "partial";
  const assistantPanel = assistantOpen ? (
    <Assistant
      token={token.trim()}
      alertId={chatAlertId}
      alertTitle={chatAlert?.title}
      onClose={() => setActiveAssistantOpen(false)}
      onActionCompleted={() => void refreshStatus(token.trim())}
    />
  ) : null;

  if (!authChecked) {
    return <main className="auth-landing">Vérification de la session…</main>;
  }

  if (!token.trim()) {
    return (
      <AuthLanding
        accountExists={accountExists}
        onLogin={(email, password) =>
          authenticate("login", email, password)
        }
        onRegister={(email, password) =>
          authenticate("register", email, password)
        }
      />
    );
  }

  return (
    <div
      className="app-shell"
      data-theme={theme}
      data-active-tab={activeTab}
    >
      <aside className="app-sidebar">
        <div className="app-brand">
          <img src={nodexLogo} alt="" />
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
            className={activeTab === "resources" ? "is-active" : ""}
            type="button"
            aria-current={activeTab === "resources" ? "page" : undefined}
            onClick={() => setActiveTab("resources")}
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
              <path d="M4 19h16M6 16l3-4 3 2 5-7 2 2" />
              <circle cx="6" cy="16" r="1" />
            </svg>
            <span>Ressources</span>
          </button>
          <button
            className={activeTab === "observability" ? "is-active" : ""}
            type="button"
            aria-current={
              activeTab === "observability" ? "page" : undefined
            }
            onClick={() => setActiveTab("observability")}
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
              <path d="M3 12h4l2-7 4 14 2-7h6" />
            </svg>
            <span>Observabilité</span>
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
        <button
          className="theme-toggle"
          type="button"
          aria-label={theme === "dark" ? "Passer en mode clair" : "Passer en mode sombre"}
          onClick={() =>
            setTheme((current) => (current === "dark" ? "light" : "dark"))
          }
        >
          {theme === "dark" ? "Light" : "Dark"}
        </button>
        <button
          className="theme-toggle"
          type="button"
          onClick={() => void logout()}
        >
          Déconnexion
        </button>
      </aside>

      <div className="app-content">
        {activeTab === "settings" ? (
          <div
            className={`settings-page-layout page-enter${assistantOpen ? " has-assistant" : ""}`}
          >
            <SettingsPanel
              settings={settings}
              saving={settingsSaving}
              message={settingsMessage}
              error={settingsError || error}
              authenticated={Boolean(token.trim())}
              onSave={saveRuntimeSettings}
              onLoadReports={loadReports}
              onTestReport={testDailyReport}
              onDownloadReport={downloadDailyReport}
            />
            {assistantPanel}
          </div>
        ) : activeTab === "observability" ? (
          observability ? (
            <ObservabilityPanel data={observability} />
          ) : (
            <main className="observability-page">
              <p>Chargement de l’observabilité…</p>
            </main>
          )
        ) : activeTab === "resources" ? (
          <main className="dashboard resources-dashboard page-enter">
            <div
              className={`resources-page-layout${assistantOpen ? " has-assistant" : ""}`}
            >
              <div className="resources-page-content">
                <h2 className="resources-title">Ressources</h2>
                {error ? (
                  <p className="notice notice--error" role="alert">
                    {error}
                    {data ? " Les dernières données reçues restent affichées." : ""}
                  </p>
                ) : null}

                <section
                  className="resource-volumes"
                  aria-label="Espace libre par volume"
                >
                  {diskPartitions.length ? (
                    diskPartitions.map((partition, index) => (
                      <article
                        className="volume-card"
                        key={`${partition.mountpoint ?? "volume"}-${index}`}
                      >
                        <p>
                          Volume {partition.mountpoint || "sans point de montage"}
                          {partition.filesystem ? ` · ${partition.filesystem}` : ""}
                        </p>
                        <strong>{formatBytes(partition.free_bytes)} libres</strong>
                        <span>sur {formatBytes(partition.total_bytes)}</span>
                      </article>
                    ))
                  ) : (
                    <p className="empty-state resource-volumes__empty">
                      {loading
                        ? "Chargement des volumes…"
                        : error
                          ? "Impossible de charger les volumes."
                          : data
                            ? "L’API n’a fourni aucune donnée de volume."
                            : "Connecte le serveur pour afficher l’espace libre."}
                    </p>
                  )}
                </section>

                <div className="resources-details-grid">
                  <section
                    className="resource-panel"
                    aria-labelledby="processes-heading"
                  >
                    <div className="resource-panel__heading">
                      <h2 id="processes-heading">Processus actifs</h2>
                    </div>
                    {topProcesses.length ? (
                      <div className="resource-table-wrap">
                        <table className="resource-table">
                          <thead>
                            <tr>
                              <th scope="col">Processus</th>
                              <th scope="col">PID</th>
                              <th scope="col">CPU</th>
                              <th scope="col">RAM</th>
                            </tr>
                          </thead>
                          <tbody>
                            {topProcesses.map((process) => (
                              <tr key={`${process.pid}-${process.name}`}>
                                <td><strong>{process.name}</strong></td>
                                <td>{process.pid}</td>
                                <td>{formatPercent(process.cpu_percent)}</td>
                                <td>{formatPercent(process.memory_percent)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="empty-state">
                        {loading
                          ? "Chargement des processus…"
                          : data
                            ? "Aucun processus fourni par l’API."
                            : "Connecte le serveur pour afficher les processus."}
                      </p>
                    )}
                  </section>

                  <section
                    className="resource-panel resource-panel--software"
                    aria-labelledby="software-heading"
                  >
                    <div className="resource-panel__heading">
                      <h2 id="software-heading">Logiciels</h2>
                      {typeof softwareTotal === "number" &&
                      Number.isFinite(softwareTotal) ? (
                        <span>{softwareTotal.toLocaleString("fr-FR")}</span>
                      ) : null}
                    </div>
                    {softwareManagers.length ? (
                      <p className="software-manager-list">
                        {softwareManagers.map(([manager, count]) =>
                          `${manager} ${count}`,
                        ).join(" · ")}
                      </p>
                    ) : null}
                    <label className="software-search">
                      <span>Rechercher un logiciel</span>
                      <input
                        type="search"
                        value={softwareFilter}
                        onChange={(event) => {
                          setSoftwareFilter(event.target.value);
                          setSoftwarePage(0);
                        }}
                        placeholder="Nom ou version"
                      />
                    </label>
                    {filteredSoftware.length ? (
                      <>
                        <div className="resource-table-wrap">
                          <table className="resource-table">
                            <thead>
                              <tr>
                                <th scope="col">Nom</th>
                                <th scope="col">Version</th>
                                <th scope="col">Source</th>
                              </tr>
                            </thead>
                            <tbody>
                              {pageSoftware.map((item, index) => (
                                <tr
                                  key={`${item.manager ?? "source"}-${item.package_id ?? item.name ?? index}`}
                                >
                                  <td><strong>{item.name || item.package_id || "Sans nom"}</strong></td>
                                  <td>{item.version || "—"}</td>
                                  <td>{item.manager || "Inconnue"}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                        <nav
                          className="software-pagination"
                          aria-label="Pages des logiciels"
                        >
                          <span>
                            {pageSoftware.length} logiciels affichés sur{" "}
                            {typeof softwareTotal === "number" &&
                            Number.isFinite(softwareTotal)
                              ? softwareTotal.toLocaleString("fr-FR")
                              : filteredSoftware.length.toLocaleString("fr-FR")}
                          </span>
                          {softwarePageCount > 1 ? (
                            <div>
                              <button
                                type="button"
                                disabled={currentSoftwarePage === 0}
                                onClick={() =>
                                  setSoftwarePage(currentSoftwarePage - 1)
                                }
                              >
                                Précédent
                              </button>
                              <button
                                type="button"
                                disabled={
                                  currentSoftwarePage >= softwarePageCount - 1
                                }
                                onClick={() =>
                                  setSoftwarePage(currentSoftwarePage + 1)
                                }
                              >
                                Suivant
                              </button>
                            </div>
                          ) : null}
                        </nav>
                      </>
                    ) : (
                      <p className="empty-state">
                        {loading
                          ? "Chargement de l’inventaire logiciel…"
                          : softwareAvailable
                            ? softwareFilter.trim()
                              ? "Aucun logiciel ne correspond à la recherche."
                              : "La liste détaillée des logiciels n’est pas fournie."
                            : error
                              ? "Impossible de charger l’inventaire logiciel."
                              : "L’inventaire logiciel n’est pas disponible."}
                      </p>
                    )}
                  </section>
                </div>
              </div>
              {assistantPanel}
            </div>
          </main>
        ) : (
      <main className="dashboard page-enter">
        <div className="overview-toolbar">
          <p className="updated-at" role="status">
            {data
              ? `Mis à jour ${formatUpdateTime(lastUpdatedAt)} · ${error ? "API indisponible, dernier état affiché" : data.simulation ? "Données simulées" : "Serveur connecté"}${isPartial ? " · collecte partielle" : ""}`
              : error || "En attente des données du serveur"}
            {autoRefreshEnabled
              ? ` · Actualisation ${paused ? "en pause" : "active"}`
              : ""}
          </p>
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
                Configurer
              </button>
            ) : null}
          </div>
        </div>

        {error && !data ? (
          <p className="notice notice--error" role="alert">
            {error}
          </p>
        ) : null}
        {error && data ? (
          <p className="notice notice--error overview-stale-notice" role="status">
            {error} Les dernières données reçues restent affichées.
          </p>
        ) : null}

        <section className="overview-metrics" aria-label="État du serveur">
          {[
            { label: "Alertes P1", value: data ? p1Count.toLocaleString("fr-FR") : "—" },
            { label: "Alertes P2", value: data ? p2Count.toLocaleString("fr-FR") : "—" },
            {
              label: "Incidents actifs",
              value: activeIncidents === null ? "—" : activeIncidents.toLocaleString("fr-FR"),
            },
            { label: "CPU", value: data ? formatPercent(cpu) : "—" },
            { label: "Mémoire", value: data ? formatPercent(memory) : "—" },
            { label: "Stockage", value: data ? formatPercent(disk) : "—" },
          ].map(({ label, value }) => (
            <article className="overview-metric" key={label}>
              <span>{label}</span>
              <strong>{value}</strong>
            </article>
          ))}
        </section>

        <div className="overview-lower-grid">
        <section className="alert-workspace" aria-labelledby="log-alerts-heading">
          <div className="section-heading">
            <div>
              <h2 id="log-alerts-heading">Centre d’alertes</h2>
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
            <p className="empty-state">
              Aucune alerte détectée dans le journal de la dernière heure.
            </p>
          ) : (
            <div className="alert-split-layout">
              <section className="alert-list-panel" aria-label="Liste des alertes">
                <ul className="alert-select-list">
                  {logAlerts.map((alert) => {
                    const priority = alertPriority(alert);
                    const investigationStatus = alert.investigation?.status;
                    return (
                      <li key={alert.id}>
                        <button
                          aria-pressed={selectedAlert?.id === alert.id}
                          className={`alert-select-row${selectedAlert?.id === alert.id ? " is-selected" : ""}`}
                          onClick={() => setSelectedAlertId(alert.id)}
                          type="button"
                        >
                          <span
                            className={`alert-priority-avatar alert-priority-avatar--${priority.toLowerCase()}`}
                            aria-hidden="true"
                          >
                            {priority}
                          </span>
                          <span className="alert-select-row__content">
                            <span className="alert-select-row__heading">
                              <strong>{alert.title}</strong>
                              <time dateTime={alert.date}>
                                {formatTimestamp(alert.date)}
                              </time>
                            </span>
                            <span className="alert-select-row__meta">
                              <span
                                className={`investigation-indicator${investigationStatus ? ` investigation-indicator--${investigationStatus}` : ""}`}
                              >
                                {investigationStatus === "in_progress"
                                  ? "En cours"
                                  : investigationStatus === "completed"
                                    ? "Terminée"
                                    : investigationStatus === "failed"
                                      ? "Échec"
                                      : "À examiner"}
                              </span>
                              {alert.count > 1 ? (
                                <span className="alert-repeat-count">×{alert.count}</span>
                              ) : null}
                            </span>
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </section>

              {selectedAlert ? (
                <article className="alert-detail-panel">
                  <header className="alert-detail__header">
                    <div className="alert-detail__identity">
                      <div>
                        <h2>{selectedAlert.title}</h2>
                        <p className="alert-detail__subtitle">
                          {alertPriority(selectedAlert)} ·{" "}
                          {severityLabel(selectedAlert.severity)} ·{" "}
                          {formatLocalTime(selectedAlert.date)}
                        </p>
                      </div>
                    </div>
                    <div className="alert-detail__buttons">
                      {selectedAlert.investigation?.status !== "completed" ? (
                        <button
                          className="action-reject"
                          type="button"
                          disabled={
                            !token.trim() ||
                            investigationBusyAlertId !== null ||
                            selectedAlert.investigation?.status === "in_progress"
                          }
                          title={!token.trim() ? "Connecte-toi à l’API avant de lancer une enquête." : undefined}
                          onClick={() => void startInvestigation(selectedAlert)}
                        >
                          {investigationBusyAlertId === selectedAlert.id
                            ? "En cours…"
                            : selectedAlert.investigation?.status === "failed"
                              ? "Réessayer l’enquête"
                              : "Enquêter"}
                        </button>
                      ) : null}
                      <button
                        className="action-approve"
                        type="button"
                        disabled={!token.trim()}
                        title={!token.trim() ? "Connecte-toi à l’API pour discuter avec l’assistant." : undefined}
                        onClick={() => {
                          setChatAlertId(selectedAlert.id);
                          setChatOpen(true);
                        }}
                      >
                        Discuter
                      </button>
                    </div>
                  </header>

                  <div className="alert-bento-grid">
                    <section className="bento-card">
                      <p>{selectedAlert.evidence}</p>
                    </section>
                    <section className="bento-card">
                      <p>{selectedAlert.recommendation}</p>
                    </section>
                    <section className="bento-card bento-card--wide">
                      <div className="bento-card__heading">
                        <div>
                          <h3>Enquête</h3>
                        </div>
                      </div>
                      {selectedAlert.investigation ? (
                        <>
                          {selectedAlert.investigation.report ? (
                            <>
                              <div className="investigation-summary">
                                {reportSummary(selectedAlert.investigation.report).map(
                                  (line, index) => (
                                    <p key={index}>{line}</p>
                                  ),
                                )}
                              </div>
                              {expandedReportAlertId === selectedAlert.id ? (
                                <div className="investigation-report-full">
                                  <SafeReportText
                                    text={selectedAlert.investigation.report}
                                  />
                                  {selectedAlert.investigation.tools_used.length > 0 ? (
                                    <p className="bento-card__tools">
                                      Outils utilisés :{" "}
                                      {selectedAlert.investigation.tools_used.join(", ")}
                                    </p>
                                  ) : null}
                                </div>
                              ) : null}
                              <button
                                className="investigation-expand-link"
                                type="button"
                                aria-expanded={
                                  expandedReportAlertId === selectedAlert.id
                                }
                                onClick={() =>
                                  setExpandedReportAlertId((current) =>
                                    current === selectedAlert.id
                                      ? null
                                      : selectedAlert.id,
                                  )
                                }
                              >
                                {expandedReportAlertId === selectedAlert.id
                                  ? "Replier le rapport"
                                  : "Voir le rapport"}
                              </button>
                            </>
                          ) : (
                            <p>
                              {selectedAlert.investigation.status === "in_progress"
                                ? "L’analyse est en cours. Le rapport apparaîtra ici."
                                : "Aucun rapport n’a été fourni."}
                            </p>
                          )}
                        </>
                      ) : (
                        <p>
                          Lancez une enquête pour recueillir des preuves et établir
                          une cause probable.
                        </p>
                      )}
                      {investigationError?.alertId === selectedAlert.id ? (
                        <p className="notice notice--error" role="alert">
                          {investigationError.message}
                        </p>
                      ) : null}
                    </section>
                    <section className="bento-card bento-card--wide">
                      <h3>Action proposée</h3>
                      {selectedAlert.action ? (
                        <div className="action-proposal">
                          <p className="action-proposal__command">
                            <strong>Commande autorisée :</strong>{" "}
                            <code>{selectedAlert.action.command}</code>
                          </p>
                          {actionResults[selectedAlert.id] ? (
                            <>
                              <p
                                className={`action-decision-state action-decision-state--${actionResults[selectedAlert.id].status}`}
                                role="status"
                              >
                                {actionResults[selectedAlert.id].status === "success"
                                  ? "Réussie"
                                  : actionResults[selectedAlert.id].decision === "refused"
                                    ? "Refusée"
                                    : "Échec"}{" "}
                                à {formatLocalTime(actionResults[selectedAlert.id].date)}
                              </p>
                              {countActionErrors(actionResults[selectedAlert.id].result) !== null ? (
                                <p className="action-error-count" role="status">
                                  {countActionErrors(actionResults[selectedAlert.id].result)} erreur
                                  {countActionErrors(actionResults[selectedAlert.id].result) === 1 ? "" : "s"}
                                </p>
                              ) : null}
                            </>
                          ) : (
                            <div className="action-proposal__buttons">
                              <button
                                className="action-approve"
                                type="button"
                                disabled={loading || !token.trim() || actionBusyProposalId !== null}
                                onClick={() => void decideAction(selectedAlert, "approve")}
                              >
                                {actionBusyProposalId === selectedAlert.action.proposal_id
                                  ? "Traitement…"
                                  : "Valider"}
                              </button>
                              <button
                                className="action-reject"
                                type="button"
                                disabled={loading || !token.trim() || actionBusyProposalId !== null}
                                onClick={() => void decideAction(selectedAlert, "reject")}
                              >
                                Refuser
                              </button>
                            </div>
                          )}
                        </div>
                      ) : null}
                      {selectedAlert.ssh_actions?.map((action) => (
                        <div className="action-proposal" key={action.proposal_id}>
                          <p className="action-proposal__command">
                            <strong>{action.label} :</strong> {action.target}
                          </p>
                          {action.warning ? (
                            <p className="notice">{action.warning}</p>
                          ) : null}
                          {actionResults[selectedAlert.id] ? (
                            <>
                              <p
                                className={`action-decision-state action-decision-state--${actionResults[selectedAlert.id].status}`}
                                role="status"
                              >
                                {actionResults[selectedAlert.id].status === "success"
                                  ? "Réussie"
                                  : actionResults[selectedAlert.id].decision === "refused"
                                    ? "Refusée"
                                    : "Échec"}{" "}
                                à {formatLocalTime(actionResults[selectedAlert.id].date)}
                              </p>
                              {countActionErrors(actionResults[selectedAlert.id].result) !== null ? (
                                <p className="action-error-count" role="status">
                                  {countActionErrors(actionResults[selectedAlert.id].result)} erreur
                                  {countActionErrors(actionResults[selectedAlert.id].result) === 1 ? "" : "s"}
                                </p>
                              ) : null}
                            </>
                          ) : (
                            <div className="action-proposal__buttons">
                              <button
                                className="action-approve"
                                type="button"
                                disabled={loading || !token.trim() || actionBusyProposalId !== null}
                                onClick={() =>
                                  void decideAction(
                                    selectedAlert,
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
                                disabled={loading || !token.trim() || actionBusyProposalId !== null}
                                onClick={() =>
                                  void decideAction(
                                    selectedAlert,
                                    "reject",
                                    action.proposal_id,
                                  )
                                }
                              >
                                Refuser
                              </button>
                            </div>
                          )}
                        </div>
                      ))}
                      {selectedAlert.ssh_action_unavailable?.map((message) => (
                        <p className="notice" key={message}>
                          Action non disponible : {message}
                        </p>
                      ))}
                      {!selectedAlert.action &&
                      !selectedAlert.ssh_actions?.length &&
                      !selectedAlert.ssh_action_unavailable?.length ? (
                        <p>Aucune action n’est proposée par l’API pour cette alerte.</p>
                      ) : null}
                    </section>
                  </div>
                  {actionError ? (
                    <p className="notice notice--error" role="alert">
                      {actionError}
                    </p>
                  ) : null}
                </article>
              ) : null}
            </div>
          )}
          {data?.action_history && data.action_history.length > 0 ? (
            <details className="action-history">
              <summary>Historique des actions</summary>
              <ul>
                {data.action_history.map((entry, index) => (
                  <li key={`${entry.date}-${index}`}>
                    <span>{formatLocalTime(entry.date)}</span>
                    <strong>
                      {entry.status === "success"
                        ? "Réussie"
                        : entry.status === "failed"
                          ? "Échouée"
                          : actionDecisionLabel(entry.decision)}
                    </strong>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </section>

        {assistantPanel}
        </div>
      </main>
        )}
      </div>
      {!assistantOpen ? (
        <button
          className="chat-launcher"
          type="button"
          aria-label="Ouvrir l’assistant"
          onClick={() => {
            setChatAlertId(null);
            setActiveAssistantOpen(true);
          }}
        >
          <img src={assistantLogo} alt="" />
        </button>
      ) : null}
    </div>
  );
}
