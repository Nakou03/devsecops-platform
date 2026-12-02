import { Link } from "react-router";
import type { Project } from "../api";
import { DecisionBadge } from "../components/Badges";
import { Empty, ErrorPanel, Loading } from "../components/Status";
import { formatAge, refLabel, shortSha } from "../format";
import { useApi } from "../useApi";

export function ProjectsPage() {
  const projects = useApi<Project[]>("/projects");
  return (
    <>
      <header className="page-head">
        <h1>Projets</h1>
      </header>
      {projects.status === "loading" && <Loading />}
      {projects.status === "error" && <ErrorPanel error={projects.error} onRetry={projects.reload} />}
      {projects.status === "ok" &&
        (projects.data.length === 0 ? (
          <Empty>
            Aucun projet. Un projet apparaît au premier scan envoyé avec un jeton <code>ingest</code>.
          </Empty>
        ) : (
          <ul className="cards">
            {projects.data.map((p) => (
              <li key={p.id}>
                <Link to={`/projects/${p.id}`} className="card">
                  <span className="card-title">{p.name}</span>
                  {p.latest_scan ? (
                    <>
                      <span className="card-row">
                        <DecisionBadge decision={p.latest_scan.decision} />
                        <span className="muted small">
                          {refLabel(p.latest_scan.ref)} · {shortSha(p.latest_scan.commit_sha)} ·{" "}
                          {formatAge(p.latest_scan.generated_at)}
                        </span>
                      </span>
                      <span className="stats">
                        <span className="stat stat-blocking">
                          <strong>{p.latest_scan.blocking}</strong> bloquants
                        </span>
                        <span className="stat stat-warning">
                          <strong>{p.latest_scan.warning}</strong> avertissements
                        </span>
                        <span className="stat">
                          <strong>{p.scan_count}</strong> scans
                        </span>
                      </span>
                    </>
                  ) : (
                    <span className="muted">Aucun scan</span>
                  )}
                </Link>
              </li>
            ))}
          </ul>
        ))}
    </>
  );
}
