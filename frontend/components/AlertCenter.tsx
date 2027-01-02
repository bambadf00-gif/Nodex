import type { ReactNode } from "react";
import type {
  ActionHistoryEntry,
  ActionResult,
  AlertPriority,
  LogAlert,
} from "../types/alerts";
type AlertCenterProps = {
  dataAvailable: boolean;
  alertsProvided: boolean;
  alertsError: string | null | undefined;
  alerts: LogAlert[];
  actionHistory: ActionHistoryEntry[];
  selectedAlert: LogAlert | null;
  token: string;
  investigationBusyAlertId: string | null;
  expandedReportAlertId: string | null;
  investigationError: { alertId: string; message: string } | null;
  actionBusyProposalId: string | null;
  actionError: string;
  actionResults: Record<string, ActionResult>;
  loading: boolean;
  assistantPanel: ReactNode;
  onSelectAlert: (id: string) => void;
  onStartInvestigation: (alert: LogAlert) => void;
  onDiscuss: (alert: LogAlert) => void;
  onExpandReport: (id: string) => void;
  onDecideAction: (
    alert: LogAlert,
    decision: "approve" | "reject",
    proposalId?: string,
  ) => void;
};

function alertPriority(alert: LogAlert): AlertPriority {
  if (alert.priority) return alert.priority;
  if (alert.severity === "critical") return "P1";
  if (alert.severity === "high") return "P2";
  if (alert.severity === "medium") return "P3";
  return "P4";
}

function severityLabel(severity: LogAlert["severity"]): string {
  if (severity === "critical") return "Critique";
  if (severity === "high") return "Élevée";
  if (severity === "medium") return "Moyenne";
  return "Faible";
}

function formatTimestamp(value: string | undefined): string {
  if (!value) return "Heure non fournie";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Heure non fournie";
  return new Intl.DateTimeFormat("fr-FR", {
    hour: "2-digit",
    minute: "2-digit",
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

function reportSummary(report: string): string[] {
  return report
    .replace(/\r/g, "")
    .split("\n")
    .map((line) =>
      line
        .trim()
        .replace(/^#{1,6}\s*/, "")
        .replace(/^[>*\-]+\s*/, "")
        .replace(/\*\*/g, "")
        .replace(/_/g, ""),
    )
    .filter(Boolean)
    .slice(0, 3);
}

function countActionErrors(result: string): number | null {
  const match = /(\d+)\s+(?:erreur(?:s)?|errors?)\b/i.exec(result);
  if (!match) return null;
  const count = Number(match[1]);
  return Number.isFinite(count) ? count : null;
}

function actionResultText(result: ActionResult): string {
  if (result.status === "success") return "Réussie";
  if (result.decision === "refused") return "Refusée";
  return "Échec";
}

function actionDecisionLabel(decision: string): string {
  if (decision === "approved") return "Validée";
  if (decision === "refused") return "Refusée";
  return decision;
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
        if (bullet) {
          return (
            <p className="investigation-report__bullet" key={index}>
              {inline(bullet[1])}
            </p>
          );
        }
        return <p key={index}>{inline(trimmed)}</p>;
      })}
    </div>
  );
}

export function AlertCenter({
  dataAvailable,
  alertsProvided,
  alertsError,
  alerts,
  actionHistory,
  selectedAlert,
  token,
  investigationBusyAlertId,
  expandedReportAlertId,
  investigationError,
  actionBusyProposalId,
  actionError,
  actionResults,
  loading,
  assistantPanel,
  onSelectAlert,
  onStartInvestigation,
  onDiscuss,
  onExpandReport,
  onDecideAction,
}: AlertCenterProps) {
  return (
    <div className="overview-lower-grid">
      <section className="alert-workspace" aria-labelledby="log-alerts-heading">
        <div className="section-heading">
          <h2 id="log-alerts-heading">Centre d’alertes</h2>
          {dataAvailable ? (
            <span className="count-pill">
              {alerts.length} alerte{alerts.length === 1 ? "" : "s"}
            </span>
          ) : null}
        </div>
        {alertsError ? (
          <p className="notice notice--error" role="alert">
            {alertsError}
          </p>
        ) : null}
        {!dataAvailable ? (
          <p className="empty-state">
            Les alertes apparaîtront après une réponse valide de l’API.
          </p>
        ) : !alertsProvided ? (
          <p className="empty-state">
            Cette version de l’API ne fournit pas encore les alertes de journald.
          </p>
        ) : alerts.length === 0 ? (
          <p className="empty-state">
            Aucune alerte détectée dans le journal de la dernière heure.
          </p>
        ) : (
          <div className="alert-split-layout">
            <section className="alert-list-panel" aria-label="Liste des alertes">
              <ul className="alert-select-list">
                {alerts.map((alert) => {
                  const priority = alertPriority(alert);
                  const investigationStatus = alert.investigation?.status;
                  return (
                    <li key={alert.id}>
                      <button
                        aria-pressed={selectedAlert?.id === alert.id}
                        className={`alert-select-row${selectedAlert?.id === alert.id ? " is-selected" : ""}`}
                        onClick={() => onSelectAlert(alert.id)}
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
                              <span className="alert-repeat-count">
                                ×{alert.count}
                              </span>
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
                    <h2>{selectedAlert.title}</h2>
                    <p className="alert-detail__subtitle">
                      {alertPriority(selectedAlert)} ·{" "}
                      {severityLabel(selectedAlert.severity)} ·{" "}
                      {formatLocalTime(selectedAlert.date)}
                    </p>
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
                        title={
                          !token.trim()
                            ? "Connecte-toi avant de lancer une enquête."
                            : undefined
                        }
                        onClick={() => onStartInvestigation(selectedAlert)}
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
                      title={
                        !token.trim()
                          ? "Connecte-toi pour discuter avec l’assistant."
                          : undefined
                      }
                      onClick={() => onDiscuss(selectedAlert)}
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
                    <h3>Enquête</h3>
                    {selectedAlert.investigation ? (
                      selectedAlert.investigation.report ? (
                        <>
                          <div className="investigation-summary">
                            {reportSummary(
                              selectedAlert.investigation.report,
                            ).map((line, index) => (
                              <p key={index}>{line}</p>
                            ))}
                          </div>
                          {expandedReportAlertId === selectedAlert.id ? (
                            <div className="investigation-report-full">
                              <SafeReportText
                                text={selectedAlert.investigation.report}
                              />
                              {selectedAlert.investigation.tools_used.length >
                              0 ? (
                                <p className="bento-card__tools">
                                  Outils utilisés :{" "}
                                  {selectedAlert.investigation.tools_used.join(
                                    ", ",
                                  )}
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
                            onClick={() => onExpandReport(selectedAlert.id)}
                          >
                            {expandedReportAlertId === selectedAlert.id
                              ? "Replier le rapport"
                              : "Voir le rapport"}
                          </button>
                        </>
                      ) : (
                        <p>
                          {selectedAlert.investigation.status === "in_progress"
                            ? "L’analyse est en cours."
                            : "Aucun rapport n’a été fourni."}
                        </p>
                      )
                    ) : (
                      <p>
                        Lancez une enquête pour recueillir des preuves.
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
                              {actionResultText(actionResults[selectedAlert.id])}{" "}
                              à{" "}
                              {formatLocalTime(
                                actionResults[selectedAlert.id].date,
                              )}
                            </p>
                            {countActionErrors(
                              actionResults[selectedAlert.id].result,
                            ) !== null ? (
                              <p className="action-error-count" role="status">
                                {countActionErrors(
                                  actionResults[selectedAlert.id].result,
                                )} erreur
                                {countActionErrors(
                                  actionResults[selectedAlert.id].result,
                                ) === 1 ? "" : "s"}
                              </p>
                            ) : null}
                          </>
                        ) : (
                          <div className="action-proposal__buttons">
                            <button
                              className="action-approve"
                              type="button"
                              disabled={
                                loading ||
                                !token.trim() ||
                                actionBusyProposalId !== null
                              }
                              onClick={() =>
                                onDecideAction(selectedAlert, "approve")
                              }
                            >
                              {actionBusyProposalId ===
                              selectedAlert.action.proposal_id
                                ? "Traitement…"
                                : "Valider"}
                            </button>
                            <button
                              className="action-reject"
                              type="button"
                              disabled={
                                loading ||
                                !token.trim() ||
                                actionBusyProposalId !== null
                              }
                              onClick={() =>
                                onDecideAction(selectedAlert, "reject")
                              }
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
                              {actionResultText(actionResults[selectedAlert.id])}{" "}
                              à{" "}
                              {formatLocalTime(
                                actionResults[selectedAlert.id].date,
                              )}
                            </p>
                            {countActionErrors(
                              actionResults[selectedAlert.id].result,
                            ) !== null ? (
                              <p className="action-error-count" role="status">
                                {countActionErrors(
                                  actionResults[selectedAlert.id].result,
                                )} erreur
                                {countActionErrors(
                                  actionResults[selectedAlert.id].result,
                                ) === 1 ? "" : "s"}
                              </p>
                            ) : null}
                          </>
                        ) : (
                          <div className="action-proposal__buttons">
                            <button
                              className="action-approve"
                              type="button"
                              disabled={
                                loading ||
                                !token.trim() ||
                                actionBusyProposalId !== null
                              }
                              onClick={() =>
                                onDecideAction(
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
                              disabled={
                                loading ||
                                !token.trim() ||
                                actionBusyProposalId !== null
                              }
                              onClick={() =>
                                onDecideAction(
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
                      <p>Aucune action n’est proposée pour cette alerte.</p>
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
        {actionHistory.length > 0 ? (
          <details className="action-history">
            <summary>Historique des actions</summary>
            <ul>
              {actionHistory.map((entry, index) => (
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
  );
}
