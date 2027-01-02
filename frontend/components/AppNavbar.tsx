type AppTab = "overview" | "resources" | "observability" | "settings";
type Theme = "dark" | "light";

type AppNavbarProps = {
  activeTab: AppTab;
  theme: Theme;
  serverConnected: boolean;
  serverError: boolean;
  onTabChange: (tab: AppTab) => void;
  onThemeChange: () => void;
};

const nodexLogo = new URL("../asssets/nodex-logo.svg", import.meta.url).href;

export function AppNavbar({
  activeTab,
  theme,
  serverConnected,
  serverError,
  onTabChange,
  onThemeChange,
}: AppNavbarProps) {
  return (
    <aside className="app-sidebar">
      <div className="app-brand">
        <img src={nodexLogo} alt="" />
        <span>Nodex</span>
      </div>
      <nav className="app-nav" aria-label="Navigation principale">
        <button
          className={activeTab === "overview" ? "is-active" : ""}
          type="button"
          aria-current={activeTab === "overview" ? "page" : undefined}
          onClick={() => onTabChange("overview")}
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            width="19"
            height="19"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
          >
            <rect x="3" y="3" width="8" height="8" rx="2" />
            <rect x="13" y="3" width="8" height="5" rx="2" />
            <rect x="13" y="10" width="8" height="11" rx="2" />
            <rect x="3" y="13" width="8" height="8" rx="2" />
          </svg>
          <span>Vue d’ensemble</span>
        </button>
        <button
          className={activeTab === "resources" ? "is-active" : ""}
          type="button"
          aria-current={activeTab === "resources" ? "page" : undefined}
          onClick={() => onTabChange("resources")}
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            width="19"
            height="19"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
          >
            <path d="M4 19h16M6 16l3-4 3 2 5-7 2 2" />
            <circle cx="6" cy="16" r="1" />
          </svg>
          <span>Ressources</span>
        </button>
        <button
          className={activeTab === "observability" ? "is-active" : ""}
          type="button"
          aria-current={
            activeTab === "observability" ? "page" : undefined
          }
          onClick={() => onTabChange("observability")}
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            width="19"
            height="19"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
          >
            <path d="M3 12h4l2-7 4 14 2-7h6" />
          </svg>
          <span>Observabilité</span>
        </button>
        <button
          className={activeTab === "settings" ? "is-active" : ""}
          type="button"
          aria-current={activeTab === "settings" ? "page" : undefined}
          onClick={() => onTabChange("settings")}
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            width="19"
            height="19"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
          >
            <circle cx="12" cy="12" r="3" />
            <path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.8 1l-.3 1.8h-2.8l-.3-1.8a8 8 0 0 1-1.8-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.8-1l.3-1.8h2.8l.3 1.8a8 8 0 0 1 1.8 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 2Z" />
          </svg>
          <span>Paramètres</span>
        </button>
      </nav>
      <div className="app-sidebar__actions">
        <div className="app-sidebar__status">
          <span
            className={`source-badge__dot${serverConnected ? " is-online" : ""}${serverError ? " is-error" : ""}`}
          />
          <span>{serverConnected ? "Serveur connecté" : "Serveur hors ligne"}</span>
        </div>
        <button
          className="theme-toggle"
          type="button"
          aria-label={
            theme === "dark"
              ? "Passer en mode clair"
              : "Passer en mode sombre"
          }
          title={theme === "dark" ? "Mode clair" : "Mode sombre"}
          onClick={onThemeChange}
        >
          {theme === "dark" ? (
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              width="17"
              height="17"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
            >
              <circle cx="12" cy="12" r="4" />
              <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
            </svg>
          ) : (
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              width="17"
              height="17"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
            >
              <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79Z" />
            </svg>
          )}
        </button>
      </div>
    </aside>
  );
}
