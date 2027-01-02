import { useMemo, useState, type ReactNode } from "react";
import { formatBytes, formatPercent } from "../utils/format";

type Partition = {
  mountpoint?: string;
  filesystem?: string;
  free_bytes?: number | null;
  total_bytes?: number | null;
};

type ProcessEntry = {
  pid?: number;
  name?: string;
  cpu_percent?: number | null;
  memory_percent?: number | null;
};

type SoftwareEntry = {
  name?: string | null;
  version?: string | null;
  manager?: string | null;
  package_id?: string | null;
};

type ResourcesStatus = {
  report: {
    metrics?: {
      disk?: { partitions?: Partition[] } | null;
      processes?: ProcessEntry[];
    } | null;
    software_inventory?: {
      total?: number | null;
      by_manager?: Record<string, number>;
      software?: SoftwareEntry[];
    } | null;
    summary?: { total_software?: number | null };
  };
};

type ResourcesPageProps = {
  data: ResourcesStatus | null;
  error: string;
  loading: boolean;
  assistantOpen: boolean;
  assistantPanel: ReactNode;
};

function isSoftwareEntry(value: unknown): value is SoftwareEntry {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const entry = value as Record<string, unknown>;
  return (
    (entry.name === undefined ||
      entry.name === null ||
      typeof entry.name === "string") &&
    (entry.version === undefined ||
      entry.version === null ||
      typeof entry.version === "string") &&
    (entry.manager === undefined ||
      entry.manager === null ||
      typeof entry.manager === "string") &&
    (entry.package_id === undefined ||
      entry.package_id === null ||
      typeof entry.package_id === "string")
  );
}

export function ResourcesPage({
  data,
  error,
  loading,
  assistantOpen,
  assistantPanel,
}: ResourcesPageProps) {
  const [softwareFilter, setSoftwareFilter] = useState("");
  const [softwarePage, setSoftwarePage] = useState(0);
  const partitions = data?.report.metrics?.disk?.partitions;
  const diskPartitions = Array.isArray(partitions)
    ? partitions
    : [];
  const processItems = Array.isArray(data?.report.metrics?.processes)
    ? data.report.metrics.processes
    : [];
  const topProcesses = [...processItems]
    .sort((first, second) =>
      (second.cpu_percent ?? 0) - (first.cpu_percent ?? 0),
    )
    .slice(0, 10);
  const softwareInventory = data?.report.software_inventory;
  const softwareTotal =
    data?.report.summary?.total_software ?? softwareInventory?.total;
  const softwareAvailable =
    typeof softwareTotal === "number" && Number.isFinite(softwareTotal);
  const softwareItems = Array.isArray(softwareInventory?.software)
    ? softwareInventory.software.filter(isSoftwareEntry)
    : [];
  const filteredSoftware = useMemo(() => {
    const search = softwareFilter.trim().toLocaleLowerCase("fr-FR");
    return [...softwareItems]
      .filter((item) =>
        !search ||
        `${item.name ?? ""} ${item.version ?? ""} ${item.package_id ?? ""}`
          .toLocaleLowerCase("fr-FR")
          .includes(search),
      )
      .sort((first, second) =>
        (first.name ?? first.package_id ?? "").localeCompare(
          second.name ?? second.package_id ?? "",
          "fr-FR",
        ),
      );
  }, [softwareFilter, softwareItems]);
  const softwarePageSize = 6;
  const softwarePageCount = Math.ceil(
    filteredSoftware.length / softwarePageSize,
  );
  const currentSoftwarePage = Math.min(
    softwarePage,
    Math.max(0, softwarePageCount - 1),
  );
  const pageSoftware = filteredSoftware.slice(
    currentSoftwarePage * softwarePageSize,
    (currentSoftwarePage + 1) * softwarePageSize,
  );
  const softwareManagers = Object.entries(
    softwareInventory?.by_manager ?? {},
  )
    .filter((entry): entry is [string, number] =>
      typeof entry[1] === "number",
    )
    .sort((first, second) => second[1] - first[1]);

  return (
    <main className="dashboard resources-dashboard page-enter">
      <div
        className={`resources-page-layout${assistantOpen ? " has-assistant" : ""}`}
      >
        <div className="resources-page-content">
          <h2 className="resources-title">Ressources</h2>
          {error ? (
            <p className="notice notice--error" role="alert">
              {error}
              {data ? " Les dernières données reçues restent affichées." : ""}
            </p>
          ) : null}
          <section
            className="resource-volumes"
            aria-label="Espace libre par volume"
          >
            {diskPartitions.length ? (
              diskPartitions.map((partition, index) => (
                <article
                  className="volume-card"
                  key={`${partition.mountpoint ?? "volume"}-${index}`}
                >
                  <p>
                    Volume {partition.mountpoint || "sans point de montage"}
                    {partition.filesystem ? ` · ${partition.filesystem}` : ""}
                  </p>
                  <strong>{formatBytes(partition.free_bytes)} libres</strong>
                  <span>sur {formatBytes(partition.total_bytes)}</span>
                </article>
              ))
            ) : (
              <p className="empty-state resource-volumes__empty">
                {loading
                  ? "Chargement des volumes…"
                  : error
                    ? "Impossible de charger les volumes."
                    : data
                      ? "L’API n’a fourni aucune donnée de volume."
                      : "Connecte le serveur pour afficher l’espace libre."}
              </p>
            )}
          </section>
          <div className="resources-details-grid">
            <section
              className="resource-panel"
              aria-labelledby="processes-heading"
            >
              <div className="resource-panel__heading">
                <h2 id="processes-heading">Processus actifs</h2>
              </div>
              {topProcesses.length ? (
                <div className="resource-table-wrap">
                  <table className="resource-table">
                    <thead>
                      <tr>
                        <th scope="col">Processus</th>
                        <th scope="col">PID</th>
                        <th scope="col">CPU</th>
                        <th scope="col">RAM</th>
                      </tr>
                    </thead>
                    <tbody>
                      {topProcesses.map((process) => (
                        <tr key={`${process.pid}-${process.name}`}>
                          <td><strong>{process.name}</strong></td>
                          <td>{process.pid}</td>
                          <td>{formatPercent(process.cpu_percent ?? null)}</td>
                          <td>{formatPercent(process.memory_percent ?? null)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="empty-state">
                  {loading
                    ? "Chargement des processus…"
                    : data
                      ? "Aucun processus fourni par l’API."
                      : "Connecte le serveur pour afficher les processus."}
                </p>
              )}
            </section>
            <section
              className="resource-panel resource-panel--software"
              aria-labelledby="software-heading"
            >
              <div className="resource-panel__heading">
                <h2 id="software-heading">Logiciels</h2>
                {typeof softwareTotal === "number" &&
                Number.isFinite(softwareTotal) ? (
                  <span>{softwareTotal.toLocaleString("fr-FR")}</span>
                ) : null}
              </div>
              {softwareManagers.length ? (
                <p className="software-manager-list">
                  {softwareManagers.map(([manager, count]) =>
                    `${manager} ${count}`,
                  ).join(" · ")}
                </p>
              ) : null}
              <label className="software-search">
                <span>Rechercher un logiciel</span>
                <input
                  type="search"
                  value={softwareFilter}
                  onChange={(event) => {
                    setSoftwareFilter(event.target.value);
                    setSoftwarePage(0);
                  }}
                  placeholder="Nom ou version"
                />
              </label>
              {filteredSoftware.length ? (
                <>
                  <div className="resource-table-wrap">
                    <table className="resource-table">
                      <thead>
                        <tr>
                          <th scope="col">Nom</th>
                          <th scope="col">Version</th>
                          <th scope="col">Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pageSoftware.map((item, index) => (
                          <tr
                            key={`${item.manager ?? "source"}-${item.package_id ?? item.name ?? index}`}
                          >
                            <td><strong>{item.name || item.package_id || "Sans nom"}</strong></td>
                            <td>{item.version || "—"}</td>
                            <td>{item.manager || "Inconnue"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <nav
                    className="software-pagination"
                    aria-label="Pages des logiciels"
                  >
                    <span>
                      {pageSoftware.length} logiciels affichés sur{" "}
                      {typeof softwareTotal === "number" &&
                      Number.isFinite(softwareTotal)
                        ? softwareTotal.toLocaleString("fr-FR")
                        : filteredSoftware.length.toLocaleString("fr-FR")}
                    </span>
                    {softwarePageCount > 1 ? (
                      <div>
                        <button
                          type="button"
                          disabled={currentSoftwarePage === 0}
                          onClick={() =>
                            setSoftwarePage(currentSoftwarePage - 1)
                          }
                        >
                          Précédent
                        </button>
                        <button
                          type="button"
                          disabled={
                            currentSoftwarePage >= softwarePageCount - 1
                          }
                          onClick={() =>
                            setSoftwarePage(currentSoftwarePage + 1)
                          }
                        >
                          Suivant
                        </button>
                      </div>
                    ) : null}
                  </nav>
                </>
              ) : (
                <p className="empty-state">
                  {loading
                    ? "Chargement de l’inventaire logiciel…"
                    : softwareAvailable
                      ? softwareFilter.trim()
                        ? "Aucun logiciel ne correspond à la recherche."
                        : "La liste détaillée des logiciels n’est pas fournie."
                      : error
                        ? "Impossible de charger l’inventaire logiciel."
                        : "L’inventaire logiciel n’est pas disponible."}
                </p>
              )}
            </section>
          </div>
        </div>
        {assistantPanel}
      </div>
    </main>
  );
}
