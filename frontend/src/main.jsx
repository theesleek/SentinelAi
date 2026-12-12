import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, useNavigate } from 'react-router-dom'
import { Auth0Provider } from '@auth0/auth0-react'
import { ThemeProvider } from 'next-themes'
import App from './App.jsx'
import './index.css'

const auth0Domain = import.meta.env.VITE_AUTH0_DOMAIN?.trim();
const auth0ClientId = import.meta.env.VITE_AUTH0_CLIENT_ID?.trim();
const auth0Audience = import.meta.env.VITE_AUTH0_AUDIENCE?.trim();
const apiUrl = import.meta.env.VITE_API_BASE_URL?.trim();
const isE2EAuthBypass = import.meta.env.DEV && import.meta.env.VITE_E2E_AUTH_BYPASS === 'true';
const apiScopes = [
  'events:read',
  'ingest:write',
  'detection:read',
  'detection:run',
  'cicids2017:predict',
  'analytics:read',
  'analytics:run',
  'risk:run',
  'graph:read',
  'graph:write',
  'explain:read',
  'alerts:read',
  'alerts:manage',
  'incidents:read',
  'incidents:write',
  'copilot:query',
  'response:read',
  'response:manage',
  'reports:read',
  'reports:write',
].join(' ');

const ConfigurationError = () => (
  <main className="min-h-screen grid place-items-center bg-background p-6 text-foreground">
    <section className="max-w-xl rounded-xl border border-border bg-surface p-8">
      <h1 className="text-xl font-bold">Authentication configuration required</h1>
      <p className="mt-3 text-sm text-foreground/70">
        Set the Auth0 domain, SPA client ID, API audience, and backend API URL in the frontend build environment.
      </p>
    </section>
  </main>
);

const Auth0ProviderWithRouter = ({ children }) => {
  const navigate = useNavigate();
  return (
    <Auth0Provider
      domain={auth0Domain}
      clientId={auth0ClientId}
      cacheLocation="memory"
      useRefreshTokens
      authorizationParams={{
        redirect_uri: window.location.origin,
        audience: auth0Audience,
        scope: `openid profile email ${apiScopes}`,
      }}
      onRedirectCallback={(appState) => {
        navigate(appState?.returnTo || window.location.pathname, { replace: true });
      }}
    >
      {children}
    </Auth0Provider>
  );
};

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      {(auth0Domain && auth0ClientId && auth0Audience && apiUrl) || isE2EAuthBypass ? (
        <Auth0ProviderWithRouter>
          <ThemeProvider attribute="class" defaultTheme="light" enableSystem>
            <App />
          </ThemeProvider>
        </Auth0ProviderWithRouter>
      ) : <ConfigurationError />}
    </BrowserRouter>
  </React.StrictMode>,
)
