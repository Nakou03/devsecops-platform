import { useCallback, useEffect, useState } from "react";
import { ApiError, apiGet, type Query } from "./api";

export type ApiState<T> =
  | { status: "loading"; data?: undefined; error?: undefined }
  | { status: "ok"; data: T; error?: undefined }
  | { status: "error"; data?: undefined; error: ApiError };

const LOADING = { status: "loading" } as const;

/** Charge `path` à chaque changement de chemin ou de paramètres ; annule la requête précédente. */
export function useApi<T>(path: string | null, query: Query = {}): ApiState<T> & { reload: () => void } {
  const [nonce, setNonce] = useState(0);
  // Le résultat est rangé avec la clé qui l'a produit : une réponse ancienne n'est
  // jamais affichée pour de nouveaux paramètres (état « chargement » dérivé).
  const [result, setResult] = useState<{ key: string; state: ApiState<T> } | null>(null);
  const key = path === null ? null : JSON.stringify([path, query, nonce]);

  useEffect(() => {
    if (key === null) return;
    const [p, q] = JSON.parse(key) as [string, Query];
    const ctrl = new AbortController();
    apiGet<T>(p, q, ctrl.signal).then(
      (data) => setResult({ key, state: { status: "ok", data } }),
      (err: unknown) => {
        if (ctrl.signal.aborted) return;
        const error = err instanceof ApiError ? err : new ApiError(0, String(err));
        setResult({ key, state: { status: "error", error } });
      },
    );
    return () => ctrl.abort();
  }, [key]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  const state = result !== null && result.key === key ? result.state : LOADING;
  return { ...state, reload };
}
