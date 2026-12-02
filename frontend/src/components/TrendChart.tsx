import { useNavigate } from "react-router";
import type { TrendPoint } from "../api";
import { formatDate, formatShortDate, shortSha } from "../format";

const W = 720;
const H = 220;
const PAD = { top: 16, right: 16, bottom: 28, left: 40 };

const SERIES = [
  { key: "warning", label: "Avertissements", className: "line-warning" },
  { key: "blocking", label: "Bloquants", className: "line-blocking" },
] as const;

function niceMax(v: number): number {
  if (v <= 5) return 5;
  const magnitude = 10 ** Math.floor(Math.log10(v));
  return Math.ceil(v / magnitude) * magnitude;
}

/** Évolution des constats bloquants et des avertissements, un point par scan. */
export function TrendChart({ points }: { points: TrendPoint[] }) {
  const navigate = useNavigate();
  const last = points.at(-1);
  if (!last) return <p className="muted">Pas encore de scan sur cette branche.</p>;

  const max = niceMax(Math.max(...points.map((p) => Math.max(p.blocking, p.warning))));
  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const x = (i: number) => PAD.left + (points.length === 1 ? innerW / 2 : (i * innerW) / (points.length - 1));
  const y = (v: number) => PAD.top + innerH - (v / max) * innerH;
  const ticks = [0, max / 2, max];
  const labelEvery = Math.max(1, Math.ceil(points.length / 8));

  return (
    <figure className="chart">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={`${points.length} scans ; dernier : ${last.blocking} bloquants, ${last.warning} avertissements`}
      >
        {ticks.map((t) => (
          <g key={t}>
            <line className="grid" x1={PAD.left} x2={W - PAD.right} y1={y(t)} y2={y(t)} />
            <text className="axis" x={PAD.left - 6} y={y(t) + 4} textAnchor="end">
              {Math.round(t)}
            </text>
          </g>
        ))}
        {points.map((p, i) =>
          i % labelEvery === 0 || i === points.length - 1 ? (
            <text key={p.scan_id} className="axis" x={x(i)} y={H - 8} textAnchor="middle">
              {formatShortDate(p.generated_at)}
            </text>
          ) : null,
        )}
        {SERIES.map((s) => (
          <g key={s.key} className={s.className}>
            <polyline fill="none" points={points.map((p, i) => `${x(i)},${y(p[s.key])}`).join(" ")} />
            {points.map((p, i) => (
              <circle
                key={p.scan_id}
                cx={x(i)}
                cy={y(p[s.key])}
                r={4}
                tabIndex={0}
                role="link"
                aria-label={`Scan n°${p.scan_id}, ${formatDate(p.generated_at)} : ${p[s.key]} ${s.label.toLowerCase()}`}
                onClick={() => navigate(`/scans/${p.scan_id}`)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") navigate(`/scans/${p.scan_id}`);
                }}
              >
                <title>
                  {`${formatDate(p.generated_at)} · ${shortSha(p.commit_sha)}\n${p[s.key]} ${s.label.toLowerCase()}`}
                </title>
              </circle>
            ))}
          </g>
        ))}
      </svg>
      <figcaption className="legend">
        {SERIES.map((s) => (
          <span key={s.key}>
            <span className={`swatch ${s.className}`} aria-hidden="true" />
            {s.label}
          </span>
        ))}
      </figcaption>
    </figure>
  );
}
