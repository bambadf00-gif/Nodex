import { useMemo, useState } from "react";
import type {
  AlertPriority,
  LogAlert,
} from "../types/alerts";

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

export function useAlerts(alerts: LogAlert[] | undefined) {
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const alertPriorityOrder: Record<AlertPriority, number> = {
    P1: 0,
    P2: 1,
    P3: 2,
    P4: 3,
  };
  const logAlerts = useMemo(() => {
    const grouped = new Map<string, LogAlert>();
    for (const alert of alerts ?? []) {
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
  }, [alerts]);
  const selectedAlert =
    logAlerts.find((alert) => alert.id === selectedAlertId) ??
    logAlerts[0] ??
    null;
  return {
    logAlerts,
    selectedAlert,
    selectedAlertId,
    setSelectedAlertId,
  };
}
