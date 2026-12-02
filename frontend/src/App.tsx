import { useState, useSyncExternalStore } from "react";
import { createBrowserRouter, Link, Navigate, Outlet, type RouteObject, RouterProvider, useLocation } from "react-router";
import { clearToken, getToken, onTokenChange } from "./auth";
import { LoginPage } from "./pages/LoginPage";
import { ProjectPage } from "./pages/ProjectPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import { ScanPage } from "./pages/ScanPage";

function useToken() {
  return useSyncExternalStore(onTokenChange, getToken, () => null);
}

/** Sans jeton (ou après un 401 qui l'a effacé) : retour à la connexion, puis à la page demandée. */
function Layout() {
  const token = useToken();
  const location = useLocation();
  if (!token) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return (
    <>
      <header className="topbar">
        <Link to="/" className="brand">
          <img src="/favicon.svg" alt="" width={22} height={22} />
          DevSecOps
        </Link>
        <button type="button" className="button link" onClick={clearToken}>
          Se déconnecter
        </button>
      </header>
      <main className="content">
        <Outlet />
      </main>
    </>
  );
}

function NotFound() {
  return (
    <div className="panel">
      <p>Page introuvable.</p>
      <Link to="/">Retour aux projets</Link>
    </div>
  );
}

export const routes: RouteObject[] = [
  { path: "/login", element: <LoginPage /> },
  {
    element: <Layout />,
    children: [
      { index: true, element: <ProjectsPage /> },
      { path: "projects/:projectId", element: <ProjectPage /> },
      { path: "scans/:scanId", element: <ScanPage /> },
      { path: "*", element: <NotFound /> },
    ],
  },
];

export function App() {
  const [router] = useState(() => createBrowserRouter(routes));
  return <RouterProvider router={router} />;
}
