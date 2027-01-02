import type { ReactNode } from "react";
import { formatPercent } from "../utils/format";

type OverviewPageProps = {
  data: {
    simulation?: boolean;
    report?: {
      metrics?: {
        cpu?: { usage_percent?: number | null } | null;
        memory?: { usage_percent?: number | null } | null;
        disk?: {
          partitions?: Array<{ usage_percent?: number | null }>;
        } | null;
      } | null;
      sources?: {
        system_collector?: { status?: string };
        software_inventory?: { status?: string };
      } | null;
    } | null;
    alerts?: Array<{ priority?: string }>;
    analysis?: {
      summary?: { active_incidents?: number };
      incidents?: Array<{ status?: string }>;
    };
  } | null;
  error: string;
  loading: boolean;
  lastUpdatedAt: Date | null;
  autoRefreshEnabled: boolean;
  paused: boolean;
  token: string;
  onRefresh: () => void;
  onPause: () => void;
  onSettings: () => void;
  children: ReactNode;
};

export function OverviewPage({
  data,
  error,
  loading,
  lastUpdatedAt,
  autoRefreshEnabled,
  paused,
  token,
  onRefresh,
  onPause,
  onSettings,
  children,
}: OverviewPageProps) {
  const cpu = data?.report?.metrics?.cpu?.usage_percent ?? null;
  const memory = data?.report?.metrics?.memory?.usage_percent ?? null;
  const partitions =
    data?.report?.metrics?.disk?.partitions ?? [];
  const diskValues = partitions
    .map((partition) => partition.usage_percent)
    .filter((value): value is number =>
      typeof value === "number" && Number.isFinite(value),
    );
  const disk = diskValues.length > 0 ? Math.max(...diskValues) : null;
  const alerts = data?.alerts ?? [];
  const p1Count = alerts.filter(
    (alert) => alert.priority === "P1",
  ).length;
  const p2Count = alerts.filter(
    (alert) => alert.priority === "P2",
  ).length;
  const incidents = data?.analysis?.incidents ?? [];
  const activeIncidents =
    typeof data?.analysis?.summary?.active_incidents === "number"
      ? data.analysis.summary.active_incidents
      : incidents.filter((incident) => incident.status === "active").length;
  const systemSource =
    data?.report?.sources?.system_collector?.status;
  const inventorySource =
    data?.report?.sources?.software_inventory?.status;
  const isPartial =
    systemSource === "partial" || inventorySource === "partial";
  const updated = lastUpdatedAt
    ? lastUpdatedAt.toLocaleTimeString("fr-FR", {
        hour: "2-digit",
        minute: "2-digit",
      })
    : "";
  const metrics = [
    { label: "Alertes P1", value: data ? p1Count : "—" },
    { label: "Alertes P2", value: data ? p2Count : "—" },
    { label: "Incidents actifs", value: data ? activeIncidents : "—" },
    { label: "CPU", value: data ? formatPercent(cpu) : "—" },
    { label: "Mémoire", value: data ? formatPercent(memory) : "—" },
    { label: "Stockage", value: data ? formatPercent(disk) : "—" },
  ];

  return (
    <main className="dashboard page-enter">
      <div className="overview-toolbar">
        <p className="updated-at" role="status">
          {data
            ? `Mis à jour ${updated} · ${error ? "API indisponible, dernier état affiché" : data.simulation ? "Données simulées" : "Serveur connecté"}${isPartial ? " · collecte partielle" : ""}`
            : error || "En attente des données du serveur"}
          {autoRefreshEnabled
            ? ` · Actualisation ${paused ? "en pause" : "active"}`
            : ""}
        </p>
        <div className="overview-refresh-controls">
          <button
            className="refresh-button"
            type="button"
            onClick={onRefresh}
            disabled={loading || !token.trim()}
          >
            {loading ? "Chargement…" : "Actualiser"}
          </button>
          {autoRefreshEnabled ? (
            <button
              className="pause-button"
              type="button"
              onClick={onPause}
            >
              {paused ? "Reprendre" : "Pause"}
            </button>
          ) : null}
          {!token.trim() ? (
            <button
              className="settings-link"
              type="button"
              onClick={onSettings}
            >
              Configurer
            </button>
          ) : null}
        </div>
      </div>
      {error && data ? (
        <p className="notice notice--error overview-stale-notice" role="status">
          {error} Les dernières données reçues restent affichées.
        </p>
      ) : null}
      {error && !data ? (
        <p className="notice notice--error" role="alert">
          {error}
        </p>
      ) : null}
      <section className="overview-metrics" aria-label="État du serveur">
        {metrics.map(({ label, value }) => (
          <article className="overview-metric" key={label}>
            <span>{label}</span>
            <strong>{value}</strong>
          </article>
        ))}
      </section>
      {children}
    </main>
  );
}
