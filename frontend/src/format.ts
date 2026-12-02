import type { Severity } from "./api";

const dateFmt = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: "short" });
const shortDateFmt = new Intl.DateTimeFormat("fr-FR", { day: "2-digit", month: "2-digit" });
const relFmt = new Intl.RelativeTimeFormat("fr", { numeric: "auto" });

export const formatDate = (iso: string): string => dateFmt.format(new Date(iso));
export const formatShortDate = (iso: string): string => shortDateFmt.format(new Date(iso));

export function formatAge(iso: string, now: Date = new Date()): string {
  const seconds = (new Date(iso).getTime() - now.getTime()) / 1000;
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31536000],
    ["month", 2592000],
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ];
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) return relFmt.format(Math.round(seconds / size), unit);
  }
  return "à l'instant";
}

export const shortSha = (sha: string | null): string => (sha ? sha.slice(0, 7) : "—");

/** refs/heads/main → main ; refs/pull/12/merge → PR #12 ; refs/tags/v1 → v1. */
export function refLabel(ref: string | null): string {
  if (!ref) return "local";
  const pr = /^refs\/pull\/(\d+)\//.exec(ref);
  if (pr) return `PR #${pr[1]}`;
  return ref.replace(/^refs\/(heads|tags)\//, "");
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: "Critique",
  HIGH: "Haute",
  MEDIUM: "Moyenne",
  LOW: "Basse",
  INFO: "Info",
};

export const TOOL_LABEL: Record<string, string> = {
  semgrep: "Semgrep (SAST)",
  trivy: "Trivy (dépendances, image)",
  gitleaks: "Gitleaks (secrets)",
  checkov: "Checkov (IaC)",
};

export const CATEGORY_LABEL: Record<string, string> = {
  sast: "Code (SAST)",
  sca: "Dépendances (SCA)",
  secret: "Secrets",
  image: "Image",
  iac: "Infrastructure (IaC)",
};

/** Seuls les liens http(s) deviennent cliquables : pas de javascript:, data:, etc. */
export function safeUrl(value: string): string | null {
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

export const plural = (n: number, one: string, many: string): string => `${n} ${n > 1 ? many : one}`;
