import { SEVERITIES, type Severity } from "../api";
import { SEVERITY_LABEL } from "../format";

/** Répartition par gravité : barre empilée + légende chiffrée (lisible sans la couleur). */
export function SeverityBar({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);
  if (total === 0) return <p className="muted">Aucun constat.</p>;
  return (
    <div className="sevbar">
      <div className="sevbar-track" aria-hidden="true">
        {SEVERITIES.map((s) =>
          counts[s] ? (
            <span key={s} className={`sev-fill-${s.toLowerCase()}`} style={{ flexGrow: counts[s] }} />
          ) : null,
        )}
      </div>
      <ul className="sevbar-legend">
        {SEVERITIES.map((s) => (
          <li key={s}>
            <span className={`dot sev-fill-${s.toLowerCase()}`} aria-hidden="true" />
            {SEVERITY_LABEL[s]} <strong>{counts[s] ?? 0}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}
