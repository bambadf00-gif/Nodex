import { useCallback, useRef, useState } from "react";
import { getSettings, getStatus } from "../src/api";
import {
  errorText,
} from "./useRuntimeSettings";
import { isServerSettings } from "../features/settings/validators";
import type { ServerSettings } from "../features/settings/types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function useServerStatus<T extends Record<string, unknown>>(
  validateStatus: (value: unknown) => value is T,
  setSettings: (settings: ServerSettings | null) => void,
  setSettingsError: (error: string) => void,
) {
  const requestInFlight = useRef(false);
  const requestVersion = useRef(0);
  const settingsToken = useRef("");
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [lastUpdatedAt, setLastUpdatedAt] = useState<Date | null>(null);
  const [autoRefreshEnabled, setAutoRefreshEnabled] = useState(false);
  const [paused, setPaused] = useState(false);

  const refreshStatus = useCallback(
    async (bearerToken: string) => {
      if (requestInFlight.current) return;
      requestInFlight.current = true;
      const version = requestVersion.current;
      setLoading(true);
      setError("");
      try {
        const { response, body } = await getStatus(bearerToken);
        if (!response.ok) {
          if (version === requestVersion.current) {
            setError(
              errorText(
                response.status,
                isRecord(body) ? body.detail : undefined,
              ),
            );
          }
          return;
        }
        if (!validateStatus(body)) {
          if (version === requestVersion.current) {
            setError("La réponse de l’API ne contient pas l’état NODEX attendu.");
          }
          return;
        }
        if (version !== requestVersion.current) return;
        setData(body);
        setLastUpdatedAt(new Date());
        setAutoRefreshEnabled(true);
        if (settingsToken.current !== bearerToken) {
          settingsToken.current = bearerToken;
          try {
            const { response: settingsResponse, body: settingsBody } =
              await getSettings(bearerToken);
            if (
              settingsResponse.ok &&
              isServerSettings(settingsBody)
            ) {
              setSettings(settingsBody);
              setSettingsError("");
            } else {
              setSettingsError(
                "Impossible de charger les paramètres serveur.",
              );
            }
          } catch {
            setSettingsError(
              "Impossible de charger les paramètres serveur.",
            );
          }
        }
      } catch {
        if (version === requestVersion.current) {
          setError(
            "API injoignable. Vérifie le réseau privé et l’adresse du backend.",
          );
        }
      } finally {
        requestInFlight.current = false;
        setLoading(false);
      }
    },
    [setSettings, setSettingsError, validateStatus],
  );

  function invalidate() {
    requestVersion.current += 1;
    setData(null);
    setLastUpdatedAt(null);
    setAutoRefreshEnabled(false);
    setPaused(false);
    setError("");
    settingsToken.current = "";
  }

  return {
    data,
    setData,
    loading,
    setLoading,
    error,
    setError,
    lastUpdatedAt,
    autoRefreshEnabled,
    setAutoRefreshEnabled,
    paused,
    setPaused,
    refreshStatus,
    invalidate,
  };
}
