export type ApiErrorBody = {
  detail?: unknown;
};

export function apiHeaders(token: string): HeadersInit {
  return {
    Authorization: `Bearer ${token}`,
  };
}

export async function apiRequest<T>(
  path: string,
  token: string,
  options: RequestInit = {},
): Promise<{ response: Response; body: T | unknown }> {
  const headers = new Headers(options.headers);
  if (token.trim()) {
    headers.set("Authorization", `Bearer ${token.trim()}`);
  }
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(path, {
    ...options,
    headers,
  });
  const body: T | unknown = await response.json().catch(() => null);
  return { response, body };
}

export function getStatus(token: string) {
  return apiRequest<unknown>("/api/v1/status", token);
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
