import { useState } from "react";
import type {
  RuntimeSettingsUpdate,
  ServerSettings,
} from "../features/settings/types";
import { isServerSettings } from "../features/settings/validators";
import { saveSettings } from "../src/api";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function errorText(status: number, detail: unknown): string {
  if (status === 401) return "Session expirée ou connexion requise.";
  if (typeof detail === "string" && detail.length > 0) return detail;
  return `L’API a répondu avec le statut HTTP ${status}.`;
}

export function useRuntimeSettings() {
  const [settings, setSettings] = useState<ServerSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function save(
    token: string,
    payload: RuntimeSettingsUpdate,
  ): Promise<boolean> {
    const bearerToken = token.trim();
    if (!bearerToken) {
      setError("Connexion requise avant d’enregistrer.");
      return false;
    }
    setSaving(true);
    setError("");
    setMessage("");
    try {
      const { response, body } = await saveSettings(
        bearerToken,
        payload,
      );
      if (!response.ok || !isServerSettings(body)) {
        throw new Error(
          errorText(
            response.status,
            isRecord(body) ? body.detail : undefined,
          ),
        );
      }
      setSettings(body);
      setMessage("Paramètres enregistrés dans SQLite sur le serveur.");
      return true;
    } catch (saveError) {
      setError(
        saveError instanceof Error
          ? saveError.message
          : "Impossible d’enregistrer les paramètres.",
      );
      return false;
    } finally {
      setSaving(false);
    }
  }

  return {
    settings,
    setSettings,
    saving,
    message,
    setMessage,
    error,
    setError,
    save,
  };
}
