import type { ReactNode } from "react";
import { Link } from "react-router";
import type { ApiError } from "../api";

export function Loading({ label = "Chargement…" }: { label?: string }) {
  return (
    <p className="muted loading" role="status">
      {label}
    </p>
  );
}

export function ErrorPanel({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  return (
    <div className="panel error" role="alert">
      <p>{error.message}</p>
      {error.status === 404 ? (
        <Link to="/">Retour aux projets</Link>
      ) : (
        onRetry && (
          <button type="button" className="button" onClick={onRetry}>
            Réessayer
          </button>
        )
      )}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}
