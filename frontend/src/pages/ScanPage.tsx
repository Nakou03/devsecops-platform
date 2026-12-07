import { Link, useParams, useSearchParams } from "react-router";
import {
  CATEGORIES,
  SEVERITIES,
  type Diff,
  type Finding,
  type FindingPage,
  type Project,
  type ScanDetail,
} from "../api";
import { DecisionBadge } from "../components/Badges";
import { FindingList } from "../components/FindingList";
import { Pagination } from "../components/Pagination";
import { SeverityBar } from "../components/SeverityBar";
import { Empty, ErrorPanel, Loading } from "../components/Status";
import { CATEGORY_LABEL, formatDate, plural, refLabel, safeUrl, SEVERITY_LABEL, shortSha, TOOL_LABEL } from "../format";
import { useApi } from "../useApi";

const PAGE_SIZE = 50;
const FILTERS = ["status", "min_severity", "tool", "category", "action", "duplicates"] as const;

export function ScanPage() {
  const scanId = Number(useParams().scanId);
  const [params, setParams] = useSearchParams();
  const base = params.get("base");
  const scan = useApi<ScanDetail>(`/scans/${scanId}`, { base });

  if (scan.status === "loading") return <Loading />;
  if (scan.status === "error") return <ErrorPanel error={scan.error} onRetry={scan.reload} />;
  const s = scan.data;
  const tab = params.get("tab") === "diff" ? "diff" : "findings";

  const update = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  return (
    <>
      <ScanHeader scan={s} />
      <Tiles scan={s} />
      <div className="grid-2">
        <section className="panel">
          <h2>Par gravité</h2>
          <SeverityBar counts={s.by_severity} />
        </section>
        <section className="panel">
          <h2>Par outil</h2>
          <ul className="tool-list">
            {Object.entries(s.by_tool).map(([tool, n]) => (
              <li key={tool}>
                <span>{TOOL_LABEL[tool] ?? tool}</span>
                <strong>{n}</strong>
              </li>
            ))}
          </ul>
        </section>
      </div>
      <ExceptionWarnings scan={s} />
      <div className="tabs" role="tablist" aria-label="Vue">
        <button type="button" role="tab" aria-selected={tab === "findings"} onClick={() => update({ tab: null })}>
          Constats ({s.total})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "diff"}
          disabled={s.base_scan_id === null}
          onClick={() => update({ tab: "diff" })}
        >
          Comparaison{s.base_scan_id !== null && ` (+${s.new_count} / −${s.fixed_count})`}
        </button>
      </div>
      <div role="tabpanel">
        {tab === "diff" && s.base_scan_id !== null ? (
          <DiffView scanId={s.id} base={s.base_scan_id} />
        ) : (
          <FindingsView scan={s} params={params} update={update} />
        )}
      </div>
    </>
  );
}

function ScanHeader({ scan: s }: { scan: ScanDetail }) {
  const project = useApi<Project>(`/projects/${s.project_id}`);
  const runUrl = s.run_url ? safeUrl(s.run_url) : null;
  const name = project.data?.name ?? `Projet ${s.project_id}`;
  return (
    <>
      <nav className="crumbs" aria-label="Fil d'Ariane">
        <Link to="/">Projets</Link> /{" "}
        <Link to={`/projects/${s.project_id}${s.ref ? `?ref=${encodeURIComponent(s.ref)}` : ""}`}>{name}</Link> /{" "}
        <span>Scan n°{s.id}</span>
      </nav>
      <header className="page-head">
        <h1>
          Scan n°{s.id} <DecisionBadge decision={s.decision} />
        </h1>
        <p className="muted">
          {refLabel(s.ref)} · <code>{shortSha(s.commit_sha)}</code> ·{" "}
          <time dateTime={s.generated_at}>{formatDate(s.generated_at)}</time>
          {runUrl && (
            <>
              {" "}
              ·{" "}
              <a href={runUrl} target="_blank" rel="noopener noreferrer">
                run GitHub Actions
              </a>
            </>
          )}
        </p>
      </header>
    </>
  );
}

function Tiles({ scan: s }: { scan: ScanDetail }) {
  return (
    <dl className="tiles">
      <div className="tile tile-blocking">
        <dt>Bloquants</dt>
        <dd>{s.blocking}</dd>
      </div>
      <div className="tile tile-warning">
        <dt>Avertissements</dt>
        <dd>{s.warning}</dd>
      </div>
      <div className="tile">
        <dt>Acceptés (exceptions)</dt>
        <dd>{s.accepted}</dd>
      </div>
      <div className="tile">
        <dt>Total</dt>
        <dd>{s.total}</dd>
      </div>
      <div className="tile">
        <dt>
          {s.base_scan_id !== null ? (
            <>
              Par rapport au <Link to={`/scans/${s.base_scan_id}`}>scan n°{s.base_scan_id}</Link>
            </>
          ) : (
            "Premier scan"
          )}
        </dt>
        <dd className="delta">
          {s.base_scan_id !== null ? (
            <>
              <span className="delta-new">+{s.new_count}</span> <span className="delta-fixed">−{s.fixed_count}</span>
            </>
          ) : (
            "—"
          )}
        </dd>
      </div>
    </dl>
  );
}

function ExceptionWarnings({ scan: s }: { scan: ScanDetail }) {
  if (s.expired_exceptions.length === 0 && s.unused_exceptions.length === 0) return null;
  return (
    <section className="panel notice">
      {s.expired_exceptions.length > 0 && (
        <p>
          <strong>Exceptions expirées :</strong> {s.expired_exceptions.join(", ")}. Les constats concernés comptent de
          nouveau.
        </p>
      )}
      {s.unused_exceptions.length > 0 && (
        <p>
          <strong>Exceptions inutilisées :</strong> {s.unused_exceptions.join(", ")}. Elles peuvent être retirées de la
          politique.
        </p>
      )}
    </section>
  );
}

function FindingsView({
  scan,
  params,
  update,
}: {
  scan: ScanDetail;
  params: URLSearchParams;
  update: (c: Record<string, string | null>) => void;
}) {
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const filters = Object.fromEntries(FILTERS.map((k) => [k, params.get(k)]));
  const { duplicates, ...apiFilters } = filters;
  const page = useApi<FindingPage>(`/scans/${scan.id}/findings`, {
    ...apiFilters,
    // Une ligne signalée par plusieurs règles Semgrep n'est affichée qu'une fois.
    grouped: duplicates === "all" ? null : "true",
    base: params.get("base"),
    limit: PAGE_SIZE,
    offset,
  });
  const set = (k: string) => (e: { target: { value: string } }) => update({ [k]: e.target.value || null, offset: null });
  const active = FILTERS.some((k) => filters[k]);

  return (
    <section className="panel">
      <form className="filters" onSubmit={(e) => e.preventDefault()} aria-label="Filtres">
        <label>
          Statut
          <select value={filters.status ?? ""} onChange={set("status")} disabled={scan.base_scan_id === null}>
            <option value="">Tous</option>
            <option value="new">Nouveaux</option>
            <option value="persistent">Déjà présents</option>
          </select>
        </label>
        <label>
          Gravité minimale
          <select value={filters.min_severity ?? ""} onChange={set("min_severity")}>
            <option value="">Toutes</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABEL[s]}
              </option>
            ))}
          </select>
        </label>
        <label>
          Décision
          <select value={filters.action ?? ""} onChange={set("action")}>
            <option value="">Toutes</option>
            <option value="block">Bloquants</option>
            <option value="warn">Avertissements</option>
            <option value="none">Informatifs</option>
          </select>
        </label>
        <label>
          Catégorie
          <select value={filters.category ?? ""} onChange={set("category")}>
            <option value="">Toutes</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {CATEGORY_LABEL[c]}
              </option>
            ))}
          </select>
        </label>
        <label>
          Outil
          <select value={filters.tool ?? ""} onChange={set("tool")}>
            <option value="">Tous</option>
            {Object.keys(scan.by_tool).map((t) => (
              <option key={t} value={t}>
                {TOOL_LABEL[t] ?? t}
              </option>
            ))}
          </select>
        </label>
        <label>
          Règles Semgrep
          <select value={filters.duplicates ?? ""} onChange={set("duplicates")} disabled={!!filters.status}>
            <option value="">Regroupées par ligne</option>
            <option value="all">Toutes les règles</option>
          </select>
        </label>
        {active && (
          <button
            type="button"
            className="button link"
            onClick={() => update(Object.fromEntries([...FILTERS, "offset"].map((k) => [k, null])))}
          >
            Effacer les filtres
          </button>
        )}
      </form>
      {page.status === "loading" && <Loading />}
      {page.status === "error" && <ErrorPanel error={page.error} onRetry={page.reload} />}
      {page.status === "ok" && (
        <>
          <p className="muted small" aria-live="polite">
            {plural(page.data.total, "constat", "constats")}
          </p>
          {page.data.items.length === 0 ? (
            <Empty>Aucun constat ne correspond.</Empty>
          ) : (
            <FindingList findings={page.data.items} showStatus={scan.base_scan_id !== null} />
          )}
          <Pagination
            total={page.data.total}
            limit={PAGE_SIZE}
            offset={offset}
            onChange={(o) => update({ offset: o ? String(o) : null })}
          />
        </>
      )}
    </section>
  );
}

function DiffView({ scanId, base }: { scanId: number; base: number }) {
  const diff = useApi<Diff>(`/scans/${scanId}/diff`, { base });
  if (diff.status === "loading") return <Loading />;
  if (diff.status === "error") return <ErrorPanel error={diff.error} onRetry={diff.reload} />;
  const d = diff.data;
  const blocking = (list: Finding[]) => list.filter((f) => f.action === "block").length;
  return (
    <>
      <dl className="tiles">
        <div className="tile">
          <dt>Bloquants corrigés</dt>
          <dd className="delta-fixed">{blocking(d.fixed)}</dd>
        </div>
        <div className="tile">
          <dt>Bloquants introduits</dt>
          <dd className={blocking(d.new) ? "delta-blocking" : undefined}>{blocking(d.new)}</dd>
        </div>
        <div className="tile">
          <dt>Corrigés (tous)</dt>
          <dd>{d.fixed_count}</dd>
        </div>
        <div className="tile">
          <dt>Nouveaux (tous)</dt>
          <dd>{d.new_count}</dd>
        </div>
      </dl>
      <p className="muted">
        Comparé au <Link to={`/scans/${base}`}>scan n°{base}</Link> : {plural(d.new_count, "nouveau", "nouveaux")},{" "}
        {plural(d.fixed_count, "corrigé", "corrigés")}, {plural(d.persistent_count, "inchangé", "inchangés")}.
        {d.truncated && " Listes tronquées aux 1000 premiers : les compteurs de bloquants portent sur ces listes."}
      </p>
      <div className="grid-2 diff">
        <section className="panel">
          <h2 className="delta-fixed">Corrigés ({d.fixed_count})</h2>
          {d.fixed.length ? <FindingList findings={d.fixed} showStatus={false} /> : <Empty>Aucun.</Empty>}
        </section>
        <section className="panel">
          <h2 className="delta-new">Nouveaux ({d.new_count})</h2>
          {d.new.length ? <FindingList findings={d.new} showStatus={false} /> : <Empty>Aucun.</Empty>}
        </section>
      </div>
    </>
  );
}
