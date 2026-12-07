import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter, RouterProvider } from "react-router";
import { routes } from "./App";
import { getToken, setToken } from "./auth";
import { diff, finding, findingPage, mockApi, project, scan, TOKEN, trend } from "./test/fixtures";

function renderAt(path: string) {
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(<RouterProvider router={router} />);
  return router;
}

const api = (extra: Record<string, unknown> = {}) =>
  mockApi({
    "/projects": [project],
    "/projects/1": project,
    "/projects/1/refs": ["refs/heads/main", "refs/pull/2/merge"],
    "/projects/1/trend": trend,
    "/projects/1/scans": [project.latest_scan],
    "/scans/2": scan(),
    "/scans/2/findings": findingPage(),
    "/scans/2/diff": diff,
    ...extra,
  });

describe("connexion", () => {
  test("sans jeton, redirige vers la connexion puis revient à la page demandée", async () => {
    api();
    const router = renderAt("/scans/2");
    const input = await screen.findByLabelText("Jeton d'accès");
    await userEvent.type(input, TOKEN);
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("heading", { name: /Scan n°2/ })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/scans/2");
    expect(getToken()).toBe(TOKEN);
  });

  test("format invalide : refusé sans appel réseau", async () => {
    const { fetchMock } = api();
    renderAt("/login");
    await userEvent.type(screen.getByLabelText("Jeton d'accès"), "motdepasse");
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(screen.getByRole("alert")).toHaveTextContent("dso_");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("jeton refusé par l'API : message, rien n'est gardé", async () => {
    api();
    renderAt("/login");
    await userEvent.type(screen.getByLabelText("Jeton d'accès"), "dso_" + "z".repeat(43));
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("jeton invalide");
    expect(getToken()).toBeNull();
  });

  test("déconnexion et jeton révoqué en cours de route", async () => {
    api({ "/projects/1": () => ({ status: 401 }) });
    setToken(TOKEN);
    renderAt("/");
    await userEvent.click(await screen.findByRole("link", { name: /devsecops-demo-app/ }));
    expect(await screen.findByLabelText("Jeton d'accès")).toBeInTheDocument();
    expect(getToken()).toBeNull();
  });

  test("le bouton de déconnexion efface le jeton", async () => {
    api();
    setToken(TOKEN);
    renderAt("/");
    await userEvent.click(await screen.findByRole("button", { name: "Se déconnecter" }));
    expect(await screen.findByLabelText("Jeton d'accès")).toBeInTheDocument();
  });
});

describe("pages", () => {
  beforeEach(() => setToken(TOKEN));

  test("liste des projets", async () => {
    api();
    renderAt("/");
    const card = await screen.findByRole("link", { name: /devsecops-demo-app/ });
    expect(within(card).getByText("Bloqué")).toBeInTheDocument();
    expect(within(card).getByText("16")).toBeInTheDocument();
  });

  test("liste vide", async () => {
    api({ "/projects": [] });
    renderAt("/");
    expect(await screen.findByText(/Aucun projet/)).toBeInTheDocument();
  });

  test("projet : graphique, historique, changement de branche", async () => {
    const { calls } = api();
    const router = renderAt("/projects/1");
    expect(await screen.findByRole("img", { name: /2 scans ; dernier : 0 bloquants/ })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "n°1" })).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Branche"), "refs/pull/2/merge");
    await waitFor(() => expect(router.state.location.search).toBe("?ref=refs%2Fpull%2F2%2Fmerge"));
    await waitFor(() =>
      expect(calls.some((u) => u.pathname.endsWith("/trend") && u.searchParams.get("ref") === "refs/pull/2/merge")).toBe(true),
    );
    await userEvent.click(screen.getAllByRole("link", { name: /Scan n°3/ })[0]!);
    expect(router.state.location.pathname).toBe("/scans/3");
  });

  test("projet inconnu : 404", async () => {
    api({ "/projects/1": () => ({ status: 404 }) });
    renderAt("/projects/1");
    expect(await screen.findByRole("alert")).toHaveTextContent("Introuvable");
    expect(screen.getByRole("link", { name: "Retour aux projets" })).toBeInTheDocument();
  });

  test("scan : synthèse, constats, filtres dans l'URL", async () => {
    const { calls } = api();
    const router = renderAt("/scans/2");
    expect(await screen.findByRole("heading", { name: /Scan n°2/ })).toHaveTextContent("Avertissement");
    expect(screen.getByRole("link", { name: "run GitHub Actions" })).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText(/EXC-OLD/)).toBeInTheDocument();
    expect(await screen.findByText("openssl : dépassement de tampon")).toBeInTheDocument();
    expect(screen.getByText("openssl 3.0.1 → 3.0.2")).toBeInTheDocument();
    // Plusieurs images : le Dockerfile d'origine est affiché.
    expect(screen.getByText("zlib 3.0.1 (pas de correctif) · frontend/Dockerfile")).toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText("Gravité minimale"), "HIGH");
    await waitFor(() => expect(router.state.location.search).toBe("?min_severity=HIGH"));
    await waitFor(() => expect(calls.at(-1)?.searchParams.get("min_severity")).toBe("HIGH"));
    await userEvent.click(screen.getByRole("button", { name: "Effacer les filtres" }));
    await waitFor(() => expect(router.state.location.search).toBe(""));
  });

  test("détail d'un constat : texte échappé, liens sûrs uniquement", async () => {
    api();
    renderAt("/scans/2");
    await userEvent.click(await screen.findByRole("button", { name: /openssl : dépassement/ }));
    expect(screen.getByText("Détail <script>alert(1)</script>")).toBeInTheDocument();
    expect(document.querySelector("script")).toBeNull();
    expect(screen.getByRole("link", { name: /nvd.nist.gov/ })).toHaveAttribute("target", "_blank");
    expect(screen.getByText("javascript:alert(1)").tagName).toBe("LI");
  });

  test("règles Semgrep regroupées par ligne, ou toutes affichées", async () => {
    const grouped = finding({
      fingerprint: "d".repeat(32),
      title: "Injection SQL",
      tool: "semgrep",
      extra: { also_reported_by: ["regle-a", "regle-b"] },
    });
    const { calls } = api({ "/scans/2/findings": findingPage([grouped]) });
    renderAt("/scans/2");
    const row = await screen.findByRole("button", { name: /Injection SQL/ });
    expect(row).toHaveTextContent("+2 règles");
    expect(calls.at(-1)?.searchParams.get("grouped")).toBe("true");

    await userEvent.click(row);
    expect(screen.getByText("Aussi signalé par")).toBeInTheDocument();
    expect(screen.getByText("regle-b")).toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText("Règles Semgrep"), "all");
    await waitFor(() => expect(calls.at(-1)?.searchParams.has("grouped")).toBe(false));
  });

  test("pagination", async () => {
    const { calls } = api({
      "/scans/2/findings": (u: URL) => ({
        status: 200,
        body: { ...findingPage([finding({ title: `page ${u.searchParams.get("offset")}` })]), total: 120 },
      }),
    });
    renderAt("/scans/2");
    expect(await screen.findByText("page 0")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Suivant" }));
    expect(await screen.findByText("page 50")).toBeInTheDocument();
    expect(screen.getByText("Page 2 / 3")).toBeInTheDocument();
    expect(calls.at(-1)?.searchParams.get("offset")).toBe("50");
  });

  test("comparaison : corrigés et nouveaux", async () => {
    api();
    renderAt("/scans/2?tab=diff");
    expect(await screen.findByRole("heading", { name: "Corrigés (1)" })).toBeInTheDocument();
    expect(screen.getByText("Bloquants corrigés").nextElementSibling).toHaveTextContent("1");
    expect(screen.getByText("Bloquants introduits").nextElementSibling).toHaveTextContent("0");
    expect(screen.getByText("Injection SQL")).toBeInTheDocument();
    expect(screen.getByText("app/app.py:42")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Nouveaux (1)" })).toBeInTheDocument();
  });

  test("premier scan : pas de comparaison possible", async () => {
    api({ "/scans/2": scan({ base_scan_id: null, new_count: null, fixed_count: null, unused_exceptions: [] }) });
    renderAt("/scans/2");
    expect(await screen.findByText("Premier scan")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Comparaison/ })).toBeDisabled();
  });

  test("erreur réseau : bouton réessayer", async () => {
    let fail = true;
    api({ "/projects": () => (fail ? { status: 500 } : { status: 200, body: [project] }) });
    renderAt("/");
    expect(await screen.findByRole("alert")).toHaveTextContent("500");
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Réessayer" }));
    expect(await screen.findByRole("link", { name: /devsecops-demo-app/ })).toBeInTheDocument();
  });

  test("page inconnue", async () => {
    api();
    renderAt("/nimporte/quoi");
    expect(await screen.findByText("Page introuvable.")).toBeInTheDocument();
  });
});
