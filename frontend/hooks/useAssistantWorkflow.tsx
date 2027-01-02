import { useCallback, useState } from "react";
import { Assistant } from "../components/Assistant";
import type { LogAlert } from "../types/alerts";

type ActiveTab = "overview" | "resources" | "observability" | "settings";

type UseAssistantWorkflowProps = {
  activeTab: ActiveTab;
  token: string;
  selectedAlert: LogAlert | null;
  logAlerts: LogAlert[];
  refreshStatus: (token: string) => Promise<void>;
};

const assistantLogo = new URL(
  "../asssets/nodex-assistant.svg",
  import.meta.url,
).href;

export function useAssistantWorkflow({
  activeTab,
  token,
  selectedAlert,
  logAlerts,
  refreshStatus,
}: UseAssistantWorkflowProps) {
  const [chatOpen, setChatOpen] = useState(
    () =>
      typeof window !== "undefined" &&
      window.matchMedia("(min-width: 1180px)").matches,
  );
  const [resourcesChatOpen, setResourcesChatOpen] = useState(false);
  const [settingsChatOpen, setSettingsChatOpen] = useState(false);
  const [chatAlertId, setChatAlertId] = useState<string | null>(null);
  const assistantOpen =
    activeTab === "resources"
      ? resourcesChatOpen
      : activeTab === "settings"
        ? settingsChatOpen
        : chatOpen;
  const setActiveAssistantOpen = useCallback(
    (open: boolean) => {
      if (activeTab === "resources") {
        setResourcesChatOpen(open);
      } else if (activeTab === "settings") {
        setSettingsChatOpen(open);
      } else {
        setChatOpen(open);
      }
    },
    [activeTab],
  );
  const chatAlert =
    logAlerts.find((alert) => alert.id === chatAlertId) ??
    (assistantOpen ? selectedAlert : null);
  const assistantPanel = assistantOpen ? (
    <Assistant
      token={token.trim()}
      alertId={chatAlertId}
      alertTitle={chatAlert?.title}
      onClose={() => setActiveAssistantOpen(false)}
      onActionCompleted={() => void refreshStatus(token.trim())}
    />
  ) : null;
  const launcher = !assistantOpen ? (
    <button
      className="chat-launcher"
      type="button"
      aria-label="Ouvrir l’assistant"
      onClick={() => {
        setChatAlertId(null);
        setActiveAssistantOpen(true);
      }}
    >
      <img src={assistantLogo} alt="" />
    </button>
  ) : null;

  function openChat(alertId: string) {
    setChatAlertId(alertId);
    setActiveAssistantOpen(true);
  }

  return {
    assistantOpen,
    chatAlertId,
    setChatAlertId,
    openChat,
    assistantPanel,
    launcher,
  };
}
