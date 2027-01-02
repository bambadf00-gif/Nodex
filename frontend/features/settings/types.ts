export type LlmProvider = "gemini" | "groq";

export type ServerSettings = {
  llm_base_url: string;
  llm_provider: LlmProvider;
  llm_models: Record<LlmProvider, string[]>;
  llm_model: string;
  llm_api_key_configured: boolean;
  llm_api_key_count: number;
  llm_api_key_counts: Record<LlmProvider, number>;
  telegram_bot_token_configured: boolean;
  telegram_admin_user_id: string;
  email_recipient: string;
  daily_report_enabled: boolean;
  daily_report_time: string;
  agent_configured: boolean;
};

export type RuntimeSettingsUpdate = {
  llm_provider?: LlmProvider;
  llm_model?: string;
  llm_api_key?: string;
  llm_api_keys?: string[];
  clear_llm_api_key?: boolean;
  telegram_bot_token?: string;
  clear_telegram_bot_token?: boolean;
  telegram_admin_user_id?: string;
  email_recipient?: string;
  daily_report_enabled?: boolean;
  daily_report_time?: string;
};

export type ReportInfo = {
  date: string;
  filename: string;
  created_at: string;
};
