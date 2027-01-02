import { useState } from "react";

export type AppTab =
  | "overview"
  | "resources"
  | "observability"
  | "settings";

export function useAppNavigation() {
  const [activeTab, setActiveTab] = useState<AppTab>("overview");
  return { activeTab, setActiveTab };
}
