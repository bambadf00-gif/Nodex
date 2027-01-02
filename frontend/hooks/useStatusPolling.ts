import { useEffect } from "react";

export function useStatusPolling(
  enabled: boolean,
  paused: boolean,
  token: string,
  refreshStatus: (token: string) => Promise<void>,
) {
  useEffect(() => {
    if (!enabled || paused || !token.trim()) return;

    const timer = window.setInterval(() => {
      void refreshStatus(token.trim());
    }, 10_000);

    return () => window.clearInterval(timer);
  }, [enabled, paused, refreshStatus, token]);
}
