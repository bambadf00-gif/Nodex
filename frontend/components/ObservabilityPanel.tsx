import { useState } from "react";

export type ObservabilityPayload = {
  backend: {
    status: string;
    uptime_seconds: number;
    cpu_percent: number;
    memory_mb: number;
    cpu_history: number[];
    memory_history: number[];
  };
  collection: {
    success: number;
    failures: number;
    last_duration_ms: number | null;
    average_duration_ms: number | null;
    last_error: string;
  };
  alerts: { current_count: number };
  notifications: {
    telegram: {
      success: number;
      failures: number;
      failure_rate_percent: number;
      last_error: string;
    };
    email: {
      success: number;
      failures: number;
      failure_rate_percent: number;
      last_error: string;
    };
  };
  workers: Record<string, { running: boolean; stopped: boolean }>;
  agent: {
    jobs: Array<{ key: string; status: string; tools: string[]; date: string }>;
    attempts_last_hour: number;
  };
  llm: { errors: number; last_error: string };
  sendmail: { errors: number; last_error: string };
  recent_events: Array<{
    date: string;
    category: string;
    message: string;
    success: boolean;
  }>;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export function isObservabilityPayload(
  value: unknown,
): value is ObservabilityPayload {
  return (
    isRecord(value) &&
    isRecord(value.backend) &&
    typeof value.backend.status === "string" &&
    isNumber(value.backend.cpu_percent) &&
    isNumber(value.backend.memory_mb) &&
    isRecord(value.collection) &&
    isNumber(value.collection.success) &&
    isNumber(value.collection.failures) &&
    isRecord(value.alerts) &&
    isNumber(value.alerts.current_count) &&
    isRecord(value.notifications) &&
    isRecord(value.notifications.telegram) &&
    isNumber(value.notifications.telegram.success) &&
    isNumber(value.notifications.telegram.failures) &&
    isRecord(value.notifications.email) &&
    isNumber(value.notifications.email.success) &&
    isNumber(value.notifications.email.failures) &&
    isRecord(value.workers) &&
    isRecord(value.agent) &&
    Array.isArray(value.agent.jobs) &&
    isRecord(value.llm) &&
    isNumber(value.llm.errors) &&
    isRecord(value.sendmail) &&
    isNumber(value.sendmail.errors) &&
    Array.isArray(value.recent_events)
  );
}

function Sparkline({ values }: { values?: number[] }) {
  const numeric = Array.isArray(values)
    ? values.filter(isNumber)
    : [];
  const safe = numeric.length > 0 ? numeric : [0];
  const min = Math.min(...safe);
  const max = Math.max(...safe);
  const range = Math.max(1, max - min);
  const points = safe
    .map((value, index) => {
      const x =
        safe.length === 1
          ? 240
          : (index / (safe.length - 1)) * 480;
      const y = 76 - ((value - min) / range) * 64;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <svg
      className="observability-chart"
      viewBox="0 0 480 82"
      preserveAspectRatio="none"
      aria-label="Historique récent"
    >
      <polyline
        points={points}
        fill="none"
        stroke="currentColor"
        strokeWidth="3"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}

export function ObservabilityPanel({
  data,
  range,
  onRangeChange,
}: {
  data: ObservabilityPayload;
  range: string;
  onRangeChange: (range: string) => void;
}) {
  const [errorPage, setErrorPage] = useState(0);
  const pageSize = 5;
  const errorTypes = [
    {
      key: "email",
      label: "E-mail non envoyé",
      count: data.notifications.email.failures,
      detail:
        data.notifications.email.last_error ||
        data.sendmail.last_error ||
        "Aucun détail disponible.",
    },
    {
      key: "collection",
      label: "Collecte en échec",
      count: data.collection.failures,
      detail: data.collection.last_error || "Aucun détail disponible.",
    },
    {
      key: "telegram",
      label: "Telegram non envoyé",
      count: data.notifications.telegram.failures,
      detail:
        data.notifications.telegram.last_error ||
        "Aucun détail disponible.",
    },
    {
      key: "llm",
      label: "Erreur LLM",
      count: data.llm.errors,
      detail: data.llm.last_error || "Aucun détail disponible.",
    },
  ].filter((error) => error.count > 0);
  const pageCount = Math.max(1, Math.ceil(errorTypes.length / pageSize));
  const currentPage = Math.min(errorPage, pageCount - 1);
  const pageErrors = errorTypes.slice(
    currentPage * pageSize,
    (currentPage + 1) * pageSize,
  );
  const activeWorkers = Object.values(data.workers).filter(
    (worker) => worker.running,
  ).length;
  const cpuHistory = Array.isArray(data.backend.cpu_history)
    ? data.backend.cpu_history
    : [data.backend.cpu_percent];
  const memoryHistory = Array.isArray(data.backend.memory_history)
    ? data.backend.memory_history
    : [data.backend.memory_mb];
  const backendGood = data.backend.status === "online";
  const collectionGood = data.collection.failures === 0;
  const telegramGood = data.notifications.telegram.failures === 0;
  const emailGood = data.notifications.email.failures === 0;

  return (
    <main className="nodex-observability">
      <header className="nodex-observability__header">
        <h1>Observabilité</h1>
        <div className="nodex-observability__range" aria-label="Période">
          {(["1h", "24h", "7j"] as const).map((value) => (
            <button
              type="button"
              key={value}
              className={range === value ? "is-active" : ""}
              onClick={() => onRangeChange(value)}
            >
              {value}
            </button>
          ))}
        </div>
      </header>

      <section className="nodex-observability__metrics" aria-label="Santé NODEX">
        <article>
          <span>Backend</span>
          <strong className={backendGood ? "is-good" : "is-bad"}>
            {backendGood ? "En ligne" : "Hors ligne"}
          </strong>
        </article>
        <article>
          <span>Collecte</span>
          <strong className={collectionGood ? "is-good" : "is-bad"}>
            {collectionGood ? "OK" : "Échec"}
          </strong>
        </article>
        <article>
          <span>Alertes</span>
          <strong>{data.alerts.current_count}</strong>
        </article>
        <article>
          <span>Workers</span>
          <strong>{activeWorkers} actifs</strong>
        </article>
        <article>
          <span>Telegram</span>
          <strong className={telegramGood ? "is-good" : "is-bad"}>
            {telegramGood ? "OK" : "Échec"}
          </strong>
        </article>
        <article>
          <span>E-mail</span>
          <strong className={emailGood ? "is-good" : "is-bad"}>
            {emailGood ? "OK" : "Échec"}
          </strong>
        </article>
      </section>

      <section className="nodex-observability__charts">
        <article>
          <div>
            <span>CPU agent</span>
            <strong>{data.backend.cpu_percent.toFixed(1)} %</strong>
          </div>
          <Sparkline values={cpuHistory} />
          <small>0 %</small>
        </article>
        <article>
          <div>
            <span>RAM agent</span>
            <strong>{data.backend.memory_mb.toFixed(1)} %</strong>
          </div>
          <Sparkline values={memoryHistory} />
          <small>0 %</small>
        </article>
      </section>

      <section className="nodex-observability__errors">
        <h2>Erreurs · {errorTypes.length} types</h2>
        {errorTypes.length === 0 ? (
          <p>Aucune erreur récente.</p>
        ) : (
          <>
            {pageErrors.map((error) => (
              <details key={error.key}>
                <summary>
                  {error.label} · {error.count} fois
                </summary>
                <p>{error.detail}</p>
              </details>
            ))}
            <footer>
              <span>
                {errorTypes.length} sur {errorTypes.length} · 5 par page
              </span>
              {pageCount > 1 ? (
                <div>
                  <button
                    type="button"
                    disabled={currentPage === 0}
                    onClick={() => setErrorPage(currentPage - 1)}
                  >
                    Précédent
                  </button>
                  <button
                    type="button"
                    disabled={currentPage >= pageCount - 1}
                    onClick={() => setErrorPage(currentPage + 1)}
                  >
                    Suivant
                  </button>
                </div>
              ) : null}
            </footer>
          </>
        )}
      </section>
    </main>
  );
}
