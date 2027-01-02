export type ApiErrorBody = {
  detail?: unknown;
};

export async function apiRequest<T>(
  path: string,
  _token: string,
  options: RequestInit = {},
): Promise<{ response: Response; body: T | unknown }> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "include",
  });
  const body: T | unknown = await response.json().catch(() => null);
  return { response, body };
}

export function getAuthStatus() {
  return apiRequest<unknown>("/api/v1/auth/status", "");
}

export function registerAuth(email: string, password: string) {
  return apiRequest<unknown>("/api/v1/auth/register", "", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export function loginAuth(email: string, password: string) {
  return apiRequest<unknown>("/api/v1/auth/login", "", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export function logoutAuth() {
  return apiRequest<unknown>("/api/v1/auth/logout", "", {
    method: "POST",
  });
}

export function getStatus(token: string) {
  return apiRequest<unknown>("/api/v1/status", token);
}

export function getObservability(token: string) {
  return apiRequest<unknown>("/api/v1/observability", token);
}

export function getSettings(token: string) {
  return apiRequest<unknown>("/api/v1/settings", token);
}

export function saveSettings(
  token: string,
  payload: unknown,
) {
  return apiRequest<unknown>("/api/v1/settings", token, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export function getReports(token: string) {
  return apiRequest<unknown>("/api/v1/reports", token);
}

export function testReport(token: string) {
  return apiRequest<unknown>("/api/v1/reports/test", token, {
    method: "POST",
  });
}

export async function downloadReport(_token: string, reportDate: string) {
  const response = await fetch(
    `/api/v1/reports/${encodeURIComponent(reportDate)}/download`,
    { credentials: "include" },
  );
  if (!response.ok) throw new Error("Impossible de télécharger le rapport.");
  return response.blob();
}

export function startInvestigation(
  token: string,
  alertId: string,
  date: string,
) {
  return apiRequest<unknown>("/api/v1/investigations", token, {
    method: "POST",
    body: JSON.stringify({ alert_id: alertId, date }),
  });
}

export function decideAction(
  token: string,
  proposalId: string,
  decision: "approve" | "reject",
) {
  return apiRequest<unknown>("/api/v1/actions/decide", token, {
    method: "POST",
    body: JSON.stringify({ proposal_id: proposalId, decision }),
  });
}

export function getChatHistory(token: string) {
  return apiRequest<unknown>("/api/chat/history", token);
}

export function sendChatMessage(
  token: string,
  message: string,
  alertId: string | null,
) {
  return apiRequest<unknown>("/api/chat", token, {
    method: "POST",
    body: JSON.stringify({ message, alert_id: alertId }),
  });
}

export function clearChatHistory(token: string) {
  return apiRequest<unknown>("/api/chat/history", token, {
    method: "DELETE",
  });
}
