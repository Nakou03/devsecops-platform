import { type FormEvent, useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router";
import { ApiError, apiGet } from "../api";
import { getToken, setToken, TOKEN_PATTERN } from "../auth";

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? "/";
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (getToken()) return <Navigate to={from} replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    const token = value.trim();
    if (!TOKEN_PATTERN.test(token)) {
      setError("Format inattendu : un jeton commence par « dso_ ».");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await apiGet("/projects", {}, undefined, token); // vérifie le jeton avant de le garder
      setToken(token);
      navigate(from, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Erreur inattendue.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <form className="panel" onSubmit={submit} noValidate>
        <h1>Plateforme DevSecOps</h1>
        <p className="muted">
          Collez un jeton de lecture, créé avec <code>devsecops-admin create-token --scope read</code>.
        </p>
        <label htmlFor="token">Jeton d'accès</label>
        <input
          id="token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          aria-invalid={error !== null}
          aria-describedby={error ? "token-error" : undefined}
          required
        />
        {error && (
          <p id="token-error" className="field-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="button primary" disabled={busy || value.trim() === ""}>
          {busy ? "Vérification…" : "Se connecter"}
        </button>
        <p className="muted small">Le jeton reste dans cet onglet et disparaît à sa fermeture.</p>
      </form>
    </main>
  );
}
