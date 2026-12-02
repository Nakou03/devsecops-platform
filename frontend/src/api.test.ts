import { ApiError, apiGet, buildPath } from "./api";
import { getToken, setToken } from "./auth";
import { mockApi, TOKEN } from "./test/fixtures";

test("buildPath ignore les paramètres vides et encode les valeurs", () => {
  expect(buildPath("/projects/1/scans", { ref: "refs/pull/1/merge", base: null, tool: "", limit: 5 })).toBe(
    "/api/v1/projects/1/scans?ref=refs%2Fpull%2F1%2Fmerge&limit=5",
  );
});

test("le jeton part dans l'en-tête, jamais dans l'URL ni en cookie", async () => {
  const { fetchMock } = mockApi({ "/projects": [] });
  setToken(TOKEN);
  await apiGet("/projects");
  const [url, init] = fetchMock.mock.calls[0]!;
  expect(String(url)).not.toContain(TOKEN);
  expect(init?.credentials).toBe("omit");
});

test("sans jeton : 401 sans appel réseau", async () => {
  const { fetchMock } = mockApi({});
  await expect(apiGet("/projects")).rejects.toMatchObject({ status: 401 });
  expect(fetchMock).not.toHaveBeenCalled();
});

test("un 401 efface le jeton", async () => {
  mockApi({});
  setToken("dso_" + "y".repeat(43));
  await expect(apiGet("/projects")).rejects.toBeInstanceOf(ApiError);
  expect(getToken()).toBeNull();
});

test("erreurs 403 et réseau", async () => {
  mockApi({ "/projects": () => ({ status: 403 }) });
  setToken(TOKEN);
  await expect(apiGet("/projects")).rejects.toMatchObject({ status: 403, message: expect.stringContaining("lecture") });
  vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
  await expect(apiGet("/projects")).rejects.toMatchObject({ status: 0, message: "API injoignable." });
});
