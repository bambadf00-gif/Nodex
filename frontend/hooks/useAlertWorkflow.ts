import { useRef, useState, type Dispatch, type SetStateAction } from "react";
import {
  decideAction as decideActionRequest,
  startInvestigation as startInvestigationRequest,
} from "../src/api";
import { errorText } from "./useRuntimeSettings";
import { isActionHistoryEntry } from "../validators/status";
import type {
  ActionHistoryEntry,
  ActionResult,
  Investigation,
  LogAlert,
} from "../types/alerts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

type AlertStatus = {
  alerts?: LogAlert[];
  action_history?: ActionHistoryEntry[];
};

type UseAlertWorkflowProps<T extends AlertStatus> = {
  token: string;
  setData: Dispatch<SetStateAction<T | null>>;
  setLoading: (loading: boolean) => void;
};

export function useAlertWorkflow<T extends AlertStatus>({
  token,
  setData,
  setLoading,
}: UseAlertWorkflowProps<T>) {
  const requestInFlight = useRef(false);
  const [actionBusyProposalId, setActionBusyProposalId] = useState<
    string | null
  >(null);
  const [actionError, setActionError] = useState("");
  const [actionResults, setActionResults] = useState<
    Record<string, ActionResult>
  >({});
  const [investigationBusyAlertId, setInvestigationBusyAlertId] = useState<
    string | null
  >(null);
  const [investigationError, setInvestigationError] = useState<{
    alertId: string;
    message: string;
  } | null>(null);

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
        throw new Error(
          "La réponse de l’API ne contient pas l’enquête attendue.",
        );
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
        throw new Error(
          "La réponse de l’API ne contient pas le résultat attendu.",
        );
      }
      const actionHistory = body.action_history.filter(
        isActionHistoryEntry,
      );
      if (actionHistory.length !== body.action_history.length) {
        throw new Error(
          "La réponse de l’API ne contient pas le résultat attendu.",
        );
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

  return {
    actionBusyProposalId,
    actionError,
    actionResults,
    investigationBusyAlertId,
    investigationError,
    startInvestigation,
    decideAction,
  };
}
