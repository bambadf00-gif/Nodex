import type {
  ActionHistoryEntry,
  LogAlert,
} from "../types/alerts";
import type { StatusPayload } from "../types/status";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

export function isActionHistoryEntry(
  value: unknown,
): value is ActionHistoryEntry {
  return (
    isRecord(value) &&
    typeof value.date === "string" &&
    typeof value.decision === "string" &&
    typeof value.result === "string" &&
    typeof value.status === "string"
  );
}

export function isLogAlert(value: unknown): value is LogAlert {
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

export function isStatusPayload(value: unknown): value is StatusPayload {
  return (
    isRecord(value) &&
    typeof value.simulation === "boolean" &&
    isRecord(value.report) &&
    isRecord(value.analysis) &&
    (value.alerts === undefined ||
      (Array.isArray(value.alerts) &&
        value.alerts.every(isLogAlert))) &&
    (value.alerts_error === undefined ||
      value.alerts_error === null ||
      typeof value.alerts_error === "string") &&
    (value.action_history === undefined ||
      (Array.isArray(value.action_history) &&
        value.action_history.every(isActionHistoryEntry)))
  );
}
