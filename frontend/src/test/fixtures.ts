import { vi } from "vitest";
import type { Diff, Finding, FindingPage, Project, ScanDetail, TrendPoint } from "../api";

export const TOKEN = "dso_" + "x".repeat(43);

export const scan = (over: Partial<ScanDetail> = {}): ScanDetail => ({
  id: 2,
  project_id: 1,
  ref: "refs/pull/2/merge",
  commit_sha: "abf0125aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  event: "pull_request",
  run_id: "46632837468",
  run_attempt: "1",
  run_url: "https://github.com/Nakou03/devsecops-demo-app/actions/runs/46632837468",
  decision: "warn",
  generator: "secgate 0.1.0",
  generated_at: "2026-12-01T10:00:00Z",
  received_at: "2026-12-01T10:01:00Z",
  total: 3,
  blocking: 0,
  warning: 2,
  accepted: 1,
  by_severity: { HIGH: 2, LOW: 1 },
  by_tool: { "trivy": 2, semgrep: 1 },
  expired_exceptions: [],
  unused_exceptions: ["EXC-OLD"],
  base_scan_id: 1,
  new_count: 2,
  fixed_count: 16,
  ...over,
});

export const finding = (over: Partial<Finding> = {}): Finding => ({
  fingerprint: "a".repeat(32),
  tool: "trivy",
  category: "image",
  rule_id: "CVE-2026-0001",
  severity: "HIGH",
  title: "openssl : dépassement de tampon",
  description: "Détail <script>alert(1)</script>",
  file: null,
  line: null,
  package: "openssl",
  installed_version: "3.0.1",
  fixed_version: "3.0.2",
  cve: "CVE-2026-0001",
  cwe: ["CWE-787"],
  confidence: null,
  references: ["https://nvd.nist.gov/vuln/detail/CVE-2026-0001", "javascript:alert(1)"],
  action: "warn",
  matched_rules: ["image-high-warn"],
  exception: null,
  extra: {},
  first_seen_at: "2026-11-20T10:00:00Z",
  status: "new",
  ...over,
});

export const project: Project = {
  id: 1,
  name: "Nakou03/devsecops-demo-app",
  default_ref: "refs/heads/main",
  created_at: "2026-11-20T10:00:00Z",
  scan_count: 2,
  latest_scan: scan({ id: 1, ref: "refs/heads/main", decision: "fail", blocking: 16, warning: 30 }),
};

export const trend: TrendPoint[] = [
  { scan_id: 1, generated_at: "2026-11-30T10:00:00Z", commit_sha: "5c1fd4b", decision: "fail", total: 50, blocking: 16, warning: 30, by_severity: {} },
  { scan_id: 3, generated_at: "2026-12-01T10:00:00Z", commit_sha: "abf0125", decision: "warn", total: 30, blocking: 0, warning: 28, by_severity: {} },
];

export const findingPage = (
  items: Finding[] = [finding(), finding({ fingerprint: "c".repeat(32), title: "zlib : lecture hors limites", package: "zlib", fixed_version: null, extra: { image: "frontend/Dockerfile" } })],
): FindingPage => ({
  total: items.length,
  limit: 50,
  offset: 0,
  items,
});

export const diff: Diff = {
  scan_id: 2,
  base_scan_id: 1,
  new_count: 1,
  fixed_count: 1,
  persistent_count: 1,
  new: [finding()],
  fixed: [finding({ fingerprint: "b".repeat(32), title: "Injection SQL", tool: "semgrep", category: "sast", package: null, file: "app/app.py", line: 42, severity: "CRITICAL", action: "block" })],
  truncated: false,
};

type Handler = unknown | ((url: URL) => { status: number; body?: unknown });

/** Remplace fetch : chaque chemin d'API renvoie la réponse prévue ; les appels sont enregistrés. */
export function mockApi(routes: Record<string, Handler>) {
  const calls: URL[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    calls.push(url);
    const auth = new Headers(init?.headers).get("Authorization");
    if (auth !== `Bearer ${TOKEN}`) return new Response("{}", { status: 401 });
    const handler = routes[url.pathname.replace("/api/v1", "")];
    if (handler === undefined) return new Response("{}", { status: 404 });
    const res = typeof handler === "function" ? (handler as (u: URL) => { status: number; body?: unknown })(url) : { status: 200, body: handler };
    return new Response(JSON.stringify(res.body ?? {}), { status: res.status, headers: { "Content-Type": "application/json" } });
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}
