// Client de l'API de la plateforme (backend/app/schemas.py).
import { clearToken, getToken } from "./auth";

export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Decision = "pass" | "warn" | "fail";
export type Action = "none" | "warn" | "block";
export type Category = "sast" | "sca" | "secret" | "image" | "iac";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const CATEGORIES: Category[] = ["sast", "sca", "secret", "image", "iac"];

export interface Scan {
  id: number;
  project_id: number;
  ref: string | null;
  commit_sha: string | null;
  event: string | null;
  run_id: string | null;
  run_attempt: string | null;
  run_url: string | null;
  decision: Decision;
  generator: string;
  generated_at: string;
  received_at: string;
  total: number;
  blocking: number;
  warning: number;
  accepted: number;
  by_severity: Partial<Record<Severity, number>>;
  by_tool: Record<string, number>;
}

export interface ScanDetail extends Scan {
  expired_exceptions: string[];
  unused_exceptions: string[];
  base_scan_id: number | null;
  new_count: number | null;
  fixed_count: number | null;
}

export interface Project {
  id: number;
  name: string;
  default_ref: string;
  created_at: string;
  scan_count: number;
  latest_scan: Scan | null;
}

export interface Finding {
  fingerprint: string;
  tool: string;
  category: Category;
  rule_id: string;
  severity: Severity;
  title: string;
  description: string;
  file: string | null;
  line: number | null;
  package: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  cve: string | null;
  cwe: string[];
  confidence: string | null;
  references: string[];
  action: Action;
  matched_rules: string[];
  exception: Record<string, unknown> | null;
  extra: Record<string, unknown>;
  first_seen_at: string | null;
  status: "new" | "persistent" | null;
}

export interface FindingPage {
  total: number;
  limit: number;
  offset: number;
  items: Finding[];
}

export interface Diff {
  scan_id: number;
  base_scan_id: number | null;
  new_count: number;
  fixed_count: number;
  persistent_count: number;
  new: Finding[];
  fixed: Finding[];
  truncated: boolean;
}

export interface TrendPoint {
  scan_id: number;
  generated_at: string;
  commit_sha: string | null;
  decision: Decision;
  total: number;
  blocking: number;
  warning: number;
  by_severity: Partial<Record<Severity, number>>;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

const UNAUTHORIZED = "Session expirée ou jeton invalide.";
const MESSAGES: Record<number, string> = {
  401: UNAUTHORIZED,
  403: "Ce jeton n'a pas le droit de lecture.",
  404: "Introuvable.",
};

export type Query = Record<string, string | number | null | undefined>;

export function buildPath(path: string, query: Query = {}): string {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v !== null && v !== undefined && v !== "") params.set(k, String(v));
  }
  const qs = params.toString();
  return `/api/v1${path}${qs ? `?${qs}` : ""}`;
}

/** GET authentifié. Un 401 efface le jeton : l'interface renvoie vers la connexion. */
export async function apiGet<T>(path: string, query?: Query, signal?: AbortSignal, token = getToken()): Promise<T> {
  if (!token) throw new ApiError(401, UNAUTHORIZED);
  let res: Response;
  try {
    res = await fetch(buildPath(path, query), {
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, "API injoignable.");
  }
  if (!res.ok) {
    if (res.status === 401) clearToken();
    throw new ApiError(res.status, MESSAGES[res.status] ?? `Erreur de l'API (${res.status}).`);
  }
  return (await res.json()) as T;
}
