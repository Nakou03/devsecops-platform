import { useState } from "react";
import type { Finding } from "../api";
import { CATEGORY_LABEL, formatAge, formatDate, safeUrl, TOOL_LABEL } from "../format";
import { ActionBadge, SeverityBadge } from "./Badges";

/** Dockerfile de l'image, quand le scan en analyse plusieurs. */
function imageOf(f: Finding): string | null {
  const image = f.extra["image"];
  return typeof image === "string" && image !== "" ? image : null;
}

/** Autres règles Semgrep qui signalent le même endroit (constat principal d'un groupe). */
function alsoReportedBy(f: Finding): string[] {
  const rules = f.extra["also_reported_by"];
  return Array.isArray(rules) ? rules.filter((r): r is string => typeof r === "string") : [];
}

function location(f: Finding): string | null {
  if (f.package) {
    const fix = f.fixed_version ? ` → ${f.fixed_version}` : " (pas de correctif)";
    const image = imageOf(f);
    return `${f.package} ${f.installed_version ?? ""}${fix}${image ? ` · ${image}` : ""}`;
  }
  if (f.file) return f.line ? `${f.file}:${f.line}` : f.file;
  return null;
}

function Details({ f }: { f: Finding }) {
  return (
    <dl className="details">
      {f.description && (
        <>
          <dt>Description</dt>
          <dd className="prewrap">{f.description}</dd>
        </>
      )}
      <dt>Outil</dt>
      <dd>
        {TOOL_LABEL[f.tool] ?? f.tool} · {CATEGORY_LABEL[f.category] ?? f.category}
      </dd>
      <dt>Règle</dt>
      <dd>
        <code>{f.rule_id}</code>
      </dd>
      {alsoReportedBy(f).length > 0 && (
        <>
          <dt>Aussi signalé par</dt>
          <dd>
            <ul className="refs">
              {alsoReportedBy(f).map((r) => (
                <li key={r}>
                  <code>{r}</code>
                </li>
              ))}
            </ul>
          </dd>
        </>
      )}
      {f.cve && (
        <>
          <dt>CVE</dt>
          <dd>{f.cve}</dd>
        </>
      )}
      {f.cwe.length > 0 && (
        <>
          <dt>CWE</dt>
          <dd>{f.cwe.join(", ")}</dd>
        </>
      )}
      {f.matched_rules.length > 0 && (
        <>
          <dt>Politique</dt>
          <dd>{f.matched_rules.join(", ")}</dd>
        </>
      )}
      {f.exception && (
        <>
          <dt>Exception</dt>
          <dd>
            {String(f.exception.reason ?? "acceptée")}
            {f.exception.expires ? ` (jusqu'au ${String(f.exception.expires)})` : ""}
          </dd>
        </>
      )}
      {f.first_seen_at && (
        <>
          <dt>Première détection</dt>
          <dd>
            <time dateTime={f.first_seen_at}>{formatDate(f.first_seen_at)}</time>
          </dd>
        </>
      )}
      <dt>Empreinte</dt>
      <dd>
        <code>{f.fingerprint}</code>
      </dd>
      {f.references.length > 0 && (
        <>
          <dt>Références</dt>
          <dd>
            <ul className="refs">
              {f.references.map((r) => {
                const href = safeUrl(r);
                return (
                  <li key={r}>
                    {href ? (
                      <a href={href} target="_blank" rel="noopener noreferrer">
                        {r}
                      </a>
                    ) : (
                      r
                    )}
                  </li>
                );
              })}
            </ul>
          </dd>
        </>
      )}
    </dl>
  );
}

function Row({ f, showStatus }: { f: Finding; showStatus: boolean }) {
  const [open, setOpen] = useState(false);
  const where = location(f);
  const others = alsoReportedBy(f).length;
  return (
    <li className={`finding action-row-${f.action}`}>
      <button type="button" className="finding-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <SeverityBadge severity={f.severity} />
        <span className="finding-main">
          <span className="finding-title">{f.title}</span>
          {where && <span className="finding-where">{where}</span>}
        </span>
        <span className="finding-meta">
          {showStatus && f.status === "new" && <span className="badge new">Nouveau</span>}
          <ActionBadge action={f.action} />
          <span className="muted small">{f.tool}</span>
          {others > 0 && (
            <span className="muted small" title="Autres règles qui signalent la même ligne">
              +{others} {others > 1 ? "règles" : "règle"}
            </span>
          )}
          {f.first_seen_at && (
            <span className="muted small" title="Première détection">
              {formatAge(f.first_seen_at)}
            </span>
          )}
        </span>
      </button>
      {open && <Details f={f} />}
    </li>
  );
}

export function FindingList({ findings, showStatus = true }: { findings: Finding[]; showStatus?: boolean }) {
  return (
    <ul className="findings">
      {findings.map((f) => (
        <Row key={f.fingerprint} f={f} showStatus={showStatus} />
      ))}
    </ul>
  );
}
