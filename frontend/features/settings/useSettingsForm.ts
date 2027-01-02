import { useEffect, useState } from "react";
import type {
  LlmProvider,
  RuntimeSettingsUpdate,
  ServerSettings,
} from "./types";

export function useSettingsForm(
  settings: ServerSettings | null,
  onSave: (value: RuntimeSettingsUpdate) => Promise<boolean>,
) {
  const [llmProvider, setLlmProvider] = useState<LlmProvider>("gemini");
  const [model, setModel] = useState("");
  const [llmApiKeys, setLlmApiKeys] = useState("");
  const [telegramToken, setTelegramToken] = useState("");
  const [adminUserId, setAdminUserId] = useState("");
  const [emailRecipient, setEmailRecipient] = useState("");
  const [dailyReportEnabled, setDailyReportEnabled] = useState(true);
  const [dailyReportTime, setDailyReportTime] = useState("23:59");
  const [clearLlmApiKey, setClearLlmApiKey] = useState(false);
  const [clearTelegramToken, setClearTelegramToken] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setLlmProvider(settings.llm_provider);
    setModel(settings.llm_model);
    setAdminUserId(settings.telegram_admin_user_id);
    setEmailRecipient(settings.email_recipient);
    setDailyReportEnabled(settings.daily_report_enabled);
    setDailyReportTime(settings.daily_report_time);
  }, [settings]);

  function changeProvider(value: string) {
    if (value !== "gemini" && value !== "groq") return;
    setLlmProvider(value);
    setModel(settings?.llm_models[value][0] ?? "");
    setLlmApiKeys("");
    setClearLlmApiKey(false);
  }

  async function saveAgent() {
    const saved = await onSave({
      llm_provider: llmProvider,
      llm_model: model.trim(),
      llm_api_keys:
        llmApiKeys.trim().length > 0
          ? llmApiKeys
              .split(/\r?\n/)
              .map((key) => key.trim())
              .filter(Boolean)
          : undefined,
      clear_llm_api_key: clearLlmApiKey,
    });
    if (saved) setLlmApiKeys("");
  }

  async function saveTelegram() {
    await onSave({
      telegram_bot_token: telegramToken.trim() || undefined,
      clear_telegram_bot_token: clearTelegramToken,
      telegram_admin_user_id: adminUserId.trim(),
    });
  }

  async function saveEmail() {
    await onSave({ email_recipient: emailRecipient.trim() });
  }

  async function saveReport() {
    await onSave({
      daily_report_enabled: dailyReportEnabled,
      daily_report_time: dailyReportTime,
    });
  }

  return {
    llmProvider,
    model,
    llmApiKeys,
    telegramToken,
    adminUserId,
    emailRecipient,
    dailyReportEnabled,
    dailyReportTime,
    clearLlmApiKey,
    clearTelegramToken,
    setModel,
    setLlmApiKeys,
    setTelegramToken,
    setAdminUserId,
    setEmailRecipient,
    setDailyReportEnabled,
    setDailyReportTime,
    setClearLlmApiKey,
    setClearTelegramToken,
    changeProvider,
    saveAgent,
    saveTelegram,
    saveEmail,
    saveReport,
  };
}
