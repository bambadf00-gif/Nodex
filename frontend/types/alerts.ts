export type AlertPriority = "P1" | "P2" | "P3" | "P4";

export type Investigation = {
  status: "in_progress" | "completed" | "failed";
  report: string;
  tools_used: string[];
};

export type SshActionProposal = {
  proposal_id: string;
  action_type:
    | "ssh_terminate_session"
    | "ssh_block_ip"
    | "ssh_lock_password";
  label: string;
  target: string;
  warning?: string;
};

export type LogAlert = {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  priority?: AlertPriority;
  date: string;
  count: number;
  evidence: string;
  recommendation: string;
  investigation?: Investigation;
  action?: { proposal_id: string; command: string };
  ssh_actions?: SshActionProposal[];
  ssh_action_unavailable?: string[];
};

export type ActionHistoryEntry = {
  date: string;
  decision: string;
  result: string;
  status: string;
};

export type ActionResult = {
  status: string;
  date: string;
  decision: string;
  result: string;
};
