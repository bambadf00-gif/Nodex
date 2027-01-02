export type UsageMetric = {
  usage_percent?: number | null;
};

export type Partition = {
  device?: string;
  filesystem?: string;
  mountpoint?: string;
  usage_percent?: number | null;
  total_bytes?: number | null;
  used_bytes?: number | null;
  free_bytes?: number | null;
};

export type ProcessEntry = {
  pid: number;
  name: string;
  cpu_percent: number;
  memory_percent: number;
};

export type SoftwareEntry = {
  name?: string | null;
  version?: string | null;
  manager?: string | null;
  package_id?: string | null;
};

export type Incident = {
  id?: string;
  type?: string;
  title?: string;
  severity?: string;
  status?: string;
};

export type AgentAnalysis = {
  status: "pending" | "running" | "complete" | "unavailable";
  text: string;
  tools_used: string[];
};

export type StatusPayload = {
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
  alerts?: import("./alerts").LogAlert[];
  alerts_error?: string | null;
  action_history?: import("./alerts").ActionHistoryEntry[];
};
