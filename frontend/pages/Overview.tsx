// import "@fontsource/manrope/latin-400.css";
// import "@fontsource/manrope/latin-500.css";
// import "@fontsource/manrope/latin-600.css";
// import "@fontsource/manrope/latin-700.css";
import { useState } from "react";
import { AppNavbar } from "../components/AppNavbar";
import { ResourcesPage } from "../components/ResourcesPage";
import { OverviewPage } from "../components/OverviewPage";
import { AlertCenter } from "../components/AlertCenter";
import { useSession } from "../hooks/useSession";
import { useObservability } from "../hooks/useObservability";
import { useReports } from "../hooks/useReports";
import { useRuntimeSettings } from "../hooks/useRuntimeSettings";
import { useServerStatus } from "../hooks/useServerStatus";
import { useAlertWorkflow } from "../hooks/useAlertWorkflow";
import { useAlerts } from "../hooks/useAlerts";
import { useAssistantWorkflow } from "../hooks/useAssistantWorkflow";
import { useAppNavigation } from "../hooks/useAppNavigation";
import { useTheme } from "../hooks/useTheme";
import { ObservabilityPanel } from "../components/ObservabilityPanel";
import { isStatusPayload } from "../validators/status";
import { useStatusPolling } from "../hooks/useStatusPolling";
import { AuthLanding } from "../components/AuthLanding";
import {
  SettingsPanel,
} from "../components/SettingsPanel";

export function Overview() {
  const { activeTab, setActiveTab } = useAppNavigation();
  const { theme, toggleTheme } = useTheme();

  const [expandedReportAlertId, setExpandedReportAlertId] = useState<
    string | null
  >(null);

  const {
    settings,
    setSettings,
    saving: settingsSaving,
    message: settingsMessage,
    error: settingsError,
    setError: setSettingsError,
    save: saveRuntimeSettingsApi,
  } = useRuntimeSettings();

  const {
    data,
    setData,
    loading,
    setLoading,
    error,
    lastUpdatedAt,
    autoRefreshEnabled,
    setAutoRefreshEnabled,
    paused,
    setPaused,
    refreshStatus,
  } = useServerStatus(isStatusPayload, setSettings, setSettingsError);

  const {
    token,
    authChecked,
    accountExists,
    authenticate,
    logout,
  } = useSession(refreshStatus, () => {
    setData(null);
    setSettings(null);
    setAutoRefreshEnabled(false);
  });

  const {
    actionBusyProposalId,
    actionError,
    actionResults,
    investigationBusyAlertId,
    investigationError,
    startInvestigation,
    decideAction,
  } = useAlertWorkflow({
    token,
    setData,
    setLoading,
  });

  const {
    observability,
    range: observabilityRange,
    setRange: setObservabilityRange,
  } = useObservability(token, activeTab);

  useStatusPolling(
    autoRefreshEnabled,
    paused,
    token,
    refreshStatus,
  );

  const {
    loadReports,
    testDailyReport,
    downloadDailyReport,
  } = useReports(token);


  const {
    logAlerts,
    selectedAlert,
    setSelectedAlertId,
  } = useAlerts(data?.alerts);
  const {
    assistantOpen,
    openChat,
    assistantPanel,
    launcher,
  } = useAssistantWorkflow({
    activeTab,
    token,
    selectedAlert,
    logAlerts,
    refreshStatus,
  });

  if (!authChecked) {
    return <main className="auth-landing">Vérification de la session…</main>;
  }

  if (!token.trim()) {
    return (
      <AuthLanding
        accountExists={accountExists}
        onLogin={(email, password) =>
          authenticate("login", email, password)
        }
        onRegister={(email, password) =>
          authenticate("register", email, password)
        }
      />
    );
  }

  return (
    <div
      className="app-shell"
      data-theme={theme}
      data-active-tab={activeTab}
    >
      <AppNavbar
        activeTab={activeTab}
        theme={theme}
        serverConnected={Boolean(data && !error)}
        serverError={Boolean(error)}
        onTabChange={setActiveTab}
        onThemeChange={toggleTheme}
      />

      <div className="app-content">
        {activeTab === "settings" ? (
          <div
            className={`settings-page-layout page-enter${assistantOpen ? " has-assistant" : ""}`}
          >
            <SettingsPanel
              settings={settings}
              saving={settingsSaving}
              message={settingsMessage}
              error={settingsError || error}
              authenticated={Boolean(token.trim())}
              onSave={(payload) =>
                saveRuntimeSettingsApi(token, payload)
              }
              onLoadReports={loadReports}
              onTestReport={testDailyReport}
              onDownloadReport={downloadDailyReport}
              onLogout={() => void logout()}
            />
            {assistantPanel}
          </div>
        ) : activeTab === "observability" ? (
          <div
            className={`observability-page-layout${assistantOpen ? " has-assistant" : ""}`}
          >
            {observability ? (
              <ObservabilityPanel
                data={observability}
                range={observabilityRange}
                onRangeChange={setObservabilityRange}
              />
            ) : (
              <main className="dashboard page-enter">
                <p>Chargement de l’observabilité…</p>
              </main>
            )}
            {assistantPanel}
          </div>
        ) : activeTab === "resources" ? (
          <ResourcesPage
            data={data}
            error={error}
            loading={loading}
            assistantOpen={assistantOpen}
            assistantPanel={assistantPanel}
          />
        ) : (
      <OverviewPage
        data={data}
        error={error}
        loading={loading}
        lastUpdatedAt={lastUpdatedAt}
        autoRefreshEnabled={autoRefreshEnabled}
        paused={paused}
        token={token}
        onRefresh={() => void refreshStatus(token.trim())}
        onPause={() => setPaused((current) => !current)}
        onSettings={() => setActiveTab("settings")}
      >
        <div className="overview-lower-grid">
        <AlertCenter
          dataAvailable={Boolean(data)}
          alertsProvided={Array.isArray(data?.alerts)}
          alertsError={data?.alerts_error}
          alerts={logAlerts}
          actionHistory={data?.action_history ?? []}
          selectedAlert={selectedAlert}
          token={token}
          investigationBusyAlertId={investigationBusyAlertId}
          expandedReportAlertId={expandedReportAlertId}
          investigationError={investigationError}
          actionBusyProposalId={actionBusyProposalId}
          actionError={actionError}
          actionResults={actionResults}
          loading={loading}
          assistantPanel={assistantPanel}
          onSelectAlert={setSelectedAlertId}
          onStartInvestigation={(alert) => void startInvestigation(alert)}
          onDiscuss={(alert) => openChat(alert.id)}
          onExpandReport={(id) =>
            setExpandedReportAlertId((current) =>
              current === id ? null : id,
            )
          }
          onDecideAction={(alert, decision, proposalId) =>
            void decideAction(alert, decision, proposalId)
          }
        />
        </div>
      </OverviewPage>
        )}
      </div>
      {launcher}
    </div>
  );
}
