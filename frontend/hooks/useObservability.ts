import { useEffect, useState } from "react";
import {
  isObservabilityPayload,
  type ObservabilityPayload,
} from "../components/ObservabilityPanel";
import { getObservability } from "../src/api";

export function useObservability(
  token: string,
  activeTab: string,
) {
  const [observability, setObservability] =
    useState<ObservabilityPayload | null>(null);
  const [range, setRange] = useState("1h");

  useEffect(() => {
    if (activeTab !== "observability" || !token.trim()) return;
    let cancelled = false;
    const load = async () => {
      const { response, body } = await getObservability(
        token.trim(),
        range,
      );
      if (
        !cancelled &&
        response.ok &&
        isObservabilityPayload(body)
      ) {
        setObservability(body);
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), 10_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeTab, token, range]);

  return { observability, range, setRange };
}
