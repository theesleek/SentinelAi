import React, { useEffect } from 'react';
import { Routes, Route, useLocation } from 'react-router-dom';
import { useAuth0 } from '@auth0/auth0-react';
import { AnimatePresence } from 'framer-motion';
import { MainLayout } from './layouts/MainLayout';
import { LandingPage } from './pages/LandingPage';
import { CommandCenter } from './pages/CommandCenter';
import { AlertInvestigation } from './pages/AlertInvestigation';
import { AttackGraphView } from './pages/AttackGraphView';
import { CopilotView } from './pages/CopilotView';
import { ReportsView } from './pages/ReportsView';
import { IncidentsView } from './pages/IncidentsView';
import { IngestionView } from './pages/IngestionView';
import { AboutTeamPage } from './pages/AboutTeamPage';
import { ContactPage } from './pages/ContactPage';
import { AUTH_UNAUTHORIZED_EVENT, setAccessTokenProvider } from './services/api';

const Auth0SessionBridge = ({ children }) => {
  const { isAuthenticated, getAccessTokenSilently, loginWithRedirect, user } = useAuth0();
  const location = useLocation();

  useEffect(() => {
    if (!isAuthenticated) {
      setAccessTokenProvider(null);
      return undefined;
    }

    setAccessTokenProvider(() => getAccessTokenSilently({
      authorizationParams: {
        audience: import.meta.env.VITE_AUTH0_AUDIENCE,
      },
    }));

    return () => setAccessTokenProvider(null);
  }, [getAccessTokenSilently, isAuthenticated, user?.sub]);

  useEffect(() => {
    const handleUnauthorized = () => {
      loginWithRedirect({ appState: { returnTo: location.pathname } });
    };
    window.addEventListener(AUTH_UNAUTHORIZED_EVENT, handleUnauthorized);
    return () => window.removeEventListener(AUTH_UNAUTHORIZED_EVENT, handleUnauthorized);
  }, [location.pathname, loginWithRedirect]);

  return children;
};

const RequireAuth = ({ children }) => {
  const { isAuthenticated, isLoading, loginWithRedirect, user } = useAuth0();
  const location = useLocation();
  const isE2EAuthBypass = import.meta.env.DEV && import.meta.env.VITE_E2E_AUTH_BYPASS === 'true';

  if (isLoading) {
    return <main className="min-h-screen grid place-items-center text-foreground">Checking sign-in…</main>;
  }
  if (!isAuthenticated && !isE2EAuthBypass) {
    return (
      <main className="min-h-screen grid place-items-center bg-background p-6 text-foreground">
        <section className="max-w-md rounded-xl border border-border bg-surface p-8 text-center">
          <h1 className="text-xl font-bold">Sign in required</h1>
          <p className="mt-2 text-sm text-foreground/70">
            Sign in with your SentinelAI account to access the security workspace.
          </p>
          <button
            type="button"
            onClick={() => loginWithRedirect({ appState: { returnTo: location.pathname } })}
            className="mt-6 rounded-md bg-primary px-4 py-2 font-semibold text-white"
          >
            Sign in
          </button>
        </section>
      </main>
    );
  }
  // Force tenant-scoped page state to remount when Auth0 changes subject.
  // This prevents account switching from displaying prior in-memory data.
  return <React.Fragment key={user?.sub || 'e2e-authenticated'}>{children}</React.Fragment>;
};

function App() {
  return (
    <Auth0SessionBridge>
      <AnimatePresence mode="wait">
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route element={<MainLayout />}>
            <Route path="/about" element={<AboutTeamPage />} />
            <Route path="/contact" element={<ContactPage />} />
          </Route>

          <Route element={<RequireAuth><MainLayout /></RequireAuth>}>
            <Route path="/dashboard" element={<CommandCenter />} />
            <Route path="/ingest" element={<IngestionView />} />
            <Route path="/alerts" element={<AlertInvestigation />} />
            <Route path="/incidents" element={<IncidentsView />} />
            <Route path="/graph" element={<AttackGraphView />} />
            <Route path="/copilot" element={<CopilotView />} />
            <Route path="/reports" element={<ReportsView />} />
          </Route>
        </Routes>
      </AnimatePresence>
    </Auth0SessionBridge>
  );
}

export default App;
