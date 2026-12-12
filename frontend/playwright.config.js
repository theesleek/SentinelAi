import { defineConfig, devices } from 'playwright/test';

export default defineConfig({
  testDir: './e2e',
  timeout: 30000,
  fullyParallel: true,
  reporter: 'list',
  use: {
    baseURL: 'http://127.0.0.1:4173',
    trace: 'retain-on-failure',
    ...devices['Desktop Chrome'],
  },
  webServer: {
    command: 'npm run dev -- --host 127.0.0.1 --port 4173',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: true,
    env: {
      VITE_AUTH0_DOMAIN: 'e2e.invalid',
      VITE_AUTH0_CLIENT_ID: 'e2e-client',
      VITE_AUTH0_AUDIENCE: 'https://e2e.invalid/api',
      VITE_API_BASE_URL: '/api',
      VITE_E2E_AUTH_BYPASS: 'true',
    },
  },
});
