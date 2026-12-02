import { formatAge, plural, refLabel, safeUrl, shortSha } from "./format";

test.each([
  ["refs/heads/main", "main"],
  ["refs/pull/12/merge", "PR #12"],
  ["refs/tags/v1.0", "v1.0"],
  [null, "local"],
])("refLabel(%s)", (ref, label) => expect(refLabel(ref)).toBe(label));

test("safeUrl ne garde que http(s)", () => {
  expect(safeUrl("https://example.org/a")).toBe("https://example.org/a");
  expect(safeUrl("http://example.org")).toBe("http://example.org/");
  expect(safeUrl("javascript:alert(1)")).toBeNull();
  expect(safeUrl("data:text/html,x")).toBeNull();
  expect(safeUrl("pas une url")).toBeNull();
});

test("shortSha, plural, formatAge", () => {
  expect(shortSha("abcdef1234567")).toBe("abcdef1");
  expect(shortSha(null)).toBe("—");
  expect(plural(1, "constat", "constats")).toBe("1 constat");
  expect(plural(3, "constat", "constats")).toBe("3 constats");
  const now = new Date("2026-12-02T10:00:00Z");
  expect(formatAge("2026-12-02T10:00:00Z", now)).toBe("à l'instant");
  expect(formatAge("2026-11-29T10:00:00Z", now)).toBe("il y a 3 jours");
});
