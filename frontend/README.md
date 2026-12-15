# SentinelAI X — Frontend

React/Vite analyst dashboard for SentinelAI X. The current interface includes the landing page, command center, ingestion, alert investigation, incidents, attack graph, AI Security Copilot, reports, About, and Contact pages.

## Stack

- React 19 and Vite
- Tailwind CSS
- React Router
- Auth0 React SDK
- Framer Motion
- Recharts and React Flow

## Local setup

Run the backend first from the repository root. It should be available at `http://127.0.0.1:8000`.

From this directory:

```powershell
npm ci
Copy-Item .env.example .env.local
npm run dev
```

Configure `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, and `VITE_AUTH0_AUDIENCE` in `.env.local`. The default `VITE_API_BASE_URL=/api` is proxied by Vite to the local FastAPI backend.

Build for production:

```powershell
npm run build
```

Run the browser tests:

```powershell
npx playwright install chromium
npm run test:e2e
```

The Playwright suite uses a development-only Auth0 bypass and mocked API responses. It checks core UI interactions; it does not validate a deployed Auth0 tenant or replace backend integration tests.

## Environment safety

Only public frontend settings should use the `VITE_` prefix. Never place provider keys, Auth0 client secrets, database credentials, or backend-only model artifact credentials in frontend environment variables.

The deployed staging workspace is protected by Vercel SSO and then by application Auth0 authentication. See the root [README](../README.md) for architecture, implemented modules, staging limitations, and demo workflow.
