import type {
  ReportInfo,
  ServerSettings,
} from "./types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isServerSettings(value: unknown): value is ServerSettings {
  return (
    isRecord(value) &&
    typeof value.llm_base_url === "string" &&
    (value.llm_provider === "gemini" || value.llm_provider === "groq") &&
    isRecord(value.llm_models) &&
    Array.isArray(value.llm_models.gemini) &&
    value.llm_models.gemini.every((model) => typeof model === "string") &&
    Array.isArray(value.llm_models.groq) &&
    value.llm_models.groq.every((model) => typeof model === "string") &&
    typeof value.llm_model === "string" &&
    typeof value.llm_api_key_configured === "boolean" &&
    typeof value.llm_api_key_count === "number" &&
    isRecord(value.llm_api_key_counts) &&
    typeof value.llm_api_key_counts.gemini === "number" &&
    typeof value.llm_api_key_counts.groq === "number" &&
    typeof value.telegram_bot_token_configured === "boolean" &&
    typeof value.telegram_admin_user_id === "string" &&
    typeof value.email_recipient === "string" &&
    typeof value.daily_report_enabled === "boolean" &&
    typeof value.daily_report_time === "string" &&
    typeof value.agent_configured === "boolean"
  );
}

export function isReportInfo(value: unknown): value is ReportInfo {
  return (
    isRecord(value) &&
    typeof value.date === "string" &&
    typeof value.filename === "string" &&
    typeof value.created_at === "string"
  );
}
