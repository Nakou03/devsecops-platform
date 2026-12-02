import { Link, useParams, useSearchParams } from "react-router";
import type { Project, Scan, TrendPoint } from "../api";
import { DecisionBadge } from "../components/Badges";
import { ErrorPanel, Loading } from "../components/Status";
import { TrendChart } from "../components/TrendChart";
import { formatDate, refLabel, shortSha } from "../format";
import { useApi } from "../useApi";

export function ProjectPage() {
  const { projectId } = useParams();
  const [params, setParams] = useSearchParams();
  const project = useApi<Project>(`/projects/${Number(projectId)}`);

  if (project.status === "loading") return <Loading />;
  if (project.status === "error") return <ErrorPanel error={project.error} onRetry={project.reload} />;

  const p = project.data;
  const ref = params.get("ref") ?? p.default_ref;
  return (
    <>
      <nav className="crumbs" aria-label="Fil d'Ariane">
        <Link to="/">Projets</Link> / <span>{p.name}</span>
      </nav>
      <header className="page-head">
        <h1>{p.name}</h1>
        <RefPicker
          projectId={p.id}
          value={ref}
          defaultRef={p.default_ref}
          onChange={(r) => setParams(r === p.default_ref ? {} : { ref: r }, { replace: true })}
        />
      </header>
      <ProjectBody projectId={p.id} refName={ref} />
    </>
  );
}

function RefPicker(props: { projectId: number; value: string; defaultRef: string; onChange: (r: string) => void }) {
  const refs = useApi<string[]>(`/projects/${props.projectId}/refs`);
  const options = new Set([props.defaultRef, props.value, ...(refs.data ?? [])]);
  return (
    <label className="inline-field">
      Branche
      <select value={props.value} onChange={(e) => props.onChange(e.target.value)}>
        {[...options].map((r) => (
          <option key={r} value={r}>
            {refLabel(r)}
            {r === props.defaultRef ? " (référence)" : ""}
          </option>
        ))}
      </select>
    </label>
  );
}

function ProjectBody({ projectId, refName }: { projectId: number; refName: string }) {
  const trend = useApi<TrendPoint[]>(`/projects/${projectId}/trend`, { ref: refName, limit: 60 });
  const scans = useApi<Scan[]>(`/projects/${projectId}/scans`, { ref: refName, limit: 50 });
  return (
    <>
      <section className="panel">
        <h2>Évolution sur {refLabel(refName)}</h2>
        {trend.status === "loading" && <Loading />}
        {trend.status === "error" && <ErrorPanel error={trend.error} onRetry={trend.reload} />}
        {trend.status === "ok" && <TrendChart points={trend.data} />}
      </section>
      <section className="panel">
        <h2>Historique des scans</h2>
        {scans.status === "loading" && <Loading />}
        {scans.status === "error" && <ErrorPanel error={scans.error} onRetry={scans.reload} />}
        {scans.status === "ok" && <ScanTable scans={scans.data} />}
      </section>
    </>
  );
}

function ScanTable({ scans }: { scans: Scan[] }) {
  if (scans.length === 0) return <p className="muted">Aucun scan sur cette branche.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">Scan</th>
            <th scope="col">Date</th>
            <th scope="col">Commit</th>
            <th scope="col">Décision</th>
            <th scope="col" className="num">
              Bloquants
            </th>
            <th scope="col" className="num">
              Avert.
            </th>
            <th scope="col" className="num">
              Total
            </th>
          </tr>
        </thead>
        <tbody>
          {scans.map((s) => (
            <tr key={s.id}>
              <td>
                <Link to={`/scans/${s.id}`}>n°{s.id}</Link>
              </td>
              <td>
                <time dateTime={s.generated_at}>{formatDate(s.generated_at)}</time>
              </td>
              <td>
                <code>{shortSha(s.commit_sha)}</code>
              </td>
              <td>
                <DecisionBadge decision={s.decision} />
              </td>
              <td className="num">{s.blocking}</td>
              <td className="num">{s.warning}</td>
              <td className="num">{s.total}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
