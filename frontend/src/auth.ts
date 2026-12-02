// Jeton de lecture. sessionStorage : effacé à la fermeture de l'onglet, jamais envoyé
// automatiquement (contrairement à un cookie), donc pas de CSRF. Le risque XSS est
// traité par la CSP stricte et l'absence de HTML brut (voir eslint.config.js).
const KEY = "devsecops.token";
const listeners = new Set<() => void>();

export const TOKEN_PATTERN = /^dso_[A-Za-z0-9_-]{20,100}$/;

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  try {
    sessionStorage.setItem(KEY, token);
  } finally {
    listeners.forEach((l) => l());
  }
}

export function clearToken(): void {
  try {
    sessionStorage.removeItem(KEY);
  } finally {
    listeners.forEach((l) => l());
  }
}

export function onTokenChange(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
