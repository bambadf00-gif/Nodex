export type ObservabilityPayload = {
  backend: {
    status: string;
    uptime_seconds: number;
    cpu_percent: number;
    memory_mb: number;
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
    };
    email: {
      success: number;
      failures: number;
      failure_rate_percent: number;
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

export function isObservabilityPayload(
  value: unknown,
): value is ObservabilityPayload {
  return (
    isRecord(value) &&
    isRecord(value.backend) &&
    isRecord(value.collection) &&
    isRecord(value.alerts) &&
    isRecord(value.notifications) &&
    isRecord(value.workers) &&
    isRecord(value.agent) &&
    isRecord(value.llm) &&
    isRecord(value.sendmail) &&
    Array.isArray(value.recent_events)
  );
}

function formatUptime(seconds: number): string {
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return `${hours}h ${minutes}min`;
}

export function ObservabilityPanel({
  data,
}: {
  data: ObservabilityPayload;
}) {
  const workerNames: Record<string, string> = {
    telegram: "Telegram",
    email: "E-mail",
    report: "Rapport PDF",
    agent_analysis: "Analyse agent",
    agent_queue: "File agent",
  };
  return (
    <main className="observability-page">
      <header className="settings-page__intro">
        <h2>Observabilité NODEX</h2>
        <p>État du backend, des workers, des collectes et des notifications.</p>
      </header>
      <section className="observability-grid">
        <article className="settings-card">
          <h3>Backend</h3>
          <strong>{data.backend.status === "online" ? "En ligne" : "Hors ligne"}</strong>
          <p>Uptime : {formatUptime(data.backend.uptime_seconds)}</p>
          <p>CPU : {data.backend.cpu_percent.toFixed(1)} %</p>
          <p>RAM : {data.backend.memory_mb.toFixed(1)} Mo</p>
        </article>
        <article className="settings-card">
          <h3>Collecte</h3>
          <p>Succès : {data.collection.success}</p>
          <p>Échecs : {data.collection.failures}</p>
          <p>Dernière durée : {data.collection.last_duration_ms ?? "—"} ms</p>
          <p>Moyenne : {data.collection.average_duration_ms ?? "—"} ms</p>
          {data.collection.last_error ? (
            <p className="notice notice--error">{data.collection.last_error}</p>
          ) : null}
        </article>
        <article className="settings-card">
          <h3>Alertes</h3>
          <strong>{data.alerts.current_count}</strong>
          <p>Alertes actives lors de la dernière collecte.</p>
        </article>
        <article className="settings-card">
          <h3>Notifications</h3>
          {(["telegram", "email"] as const).map((channel) => {
            const value = data.notifications[channel];
            return (
              <p key={channel}>
                {channel === "telegram" ? "Telegram" : "E-mail"} :
                {" "}{value.success} succès, {value.failures} échecs,
                {" "}{value.failure_rate_percent}% d’échec
              </p>
            );
          })}
        </article>
        <article className="settings-card">
          <h3>Workers</h3>
          {Object.entries(data.workers).map(([name, worker]) => (
            <p key={name}>
              {workerNames[name] ?? name} :
              {" "}{worker.running ? "actif" : "arrêté"}
              {worker.stopped ? " · stop demandé" : ""}
            </p>
          ))}
        </article>
        <article className="settings-card">
          <h3>Agent IA</h3>
          <p>Tentatives sur la dernière heure : {data.agent.attempts_last_hour}</p>
          <p>Erreurs LLM : {data.llm.errors}</p>
          {data.llm.last_error ? <p>{data.llm.last_error}</p> : null}
          <p>Erreurs sendmail : {data.sendmail.errors}</p>
          {data.sendmail.last_error ? <p>{data.sendmail.last_error}</p> : null}
        </article>
      </section>
      <section className="settings-card observability-jobs">
        <h3>Derniers jobs agent</h3>
        {data.agent.jobs.length === 0 ? (
          <p>Aucun job récent.</p>
        ) : (
          <ul>
            {data.agent.jobs.map((job) => (
              <li key={job.key}>
                <strong>{job.status}</strong> · {job.key}
                {job.tools.length ? ` · outils : ${job.tools.join(", ")}` : ""}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="settings-card observability-events">
        <h3>Événements récents</h3>
        {data.recent_events.length === 0 ? (
          <p>Aucun événement récent.</p>
        ) : (
          <ul>
            {data.recent_events.slice(0, 20).map((event, index) => (
              <li key={`${event.date}-${index}`} className={event.success ? "" : "is-error"}>
                <span>{event.date}</span> · {event.category} · {event.message}
              </li>
            ))}
          </ul>
        )}
      </section>
    </main>
  );
}
