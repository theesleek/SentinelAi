import { test, expect } from 'playwright/test';

const incident = {
  incident_id: 'INC-E2E-1',
  title: 'Synthetic investigation case',
  description: 'A browser-level evidence workspace test.',
  status: 'OPEN',
  severity: 'HIGH',
  risk_score: 82,
  owner: null,
  alert_ids: ['ALT-E2E-1'],
  event_ids: ['evt-e2e-1'],
  evidence: [
    { evidence_id: 'EVD-1', evidence_type: 'ALERT', record_id: 'ALT-E2E-1', summary: 'Synthetic alert' },
  ],
  timeline: [
    { timeline_id: 'TL-1', timestamp: '2026-01-01T12:00:00Z', event_type: 'INCIDENT_CREATED', description: 'Created from synthetic evidence.' },
  ],
  audit_history: [{ audit_id: 'IA-1', action: 'CREATE' }],
};

let currentIncident = incident;

test('incident workspace renders evidence and records an analyst note', async ({ page }) => {
  await page.route('**/*', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.resourceType() === 'document' || !path.includes('/incidents')) {
      await route.continue();
      return;
    }
    if (request.method() === 'GET' && path.endsWith('/incidents')) {
      await route.fulfill({ json: { status: 'success', incidents: [currentIncident], total_count: 1 } });
      return;
    }
    if (request.method() === 'GET' && path.includes('/incidents/INC-E2E-1')) {
      await route.fulfill({ json: { status: 'success', incident: currentIncident } });
      return;
    }
    if (request.method() === 'PATCH') {
      const body = JSON.parse(request.postData() || '{}');
      currentIncident = { ...currentIncident, status: body.status || currentIncident.status };
      await route.fulfill({ json: { status: 'success', incident: currentIncident } });
      return;
    }
    if (request.method() === 'POST') {
      currentIncident = {
        ...currentIncident,
        timeline: [...currentIncident.timeline, { timeline_id: 'TL-2', timestamp: '2026-01-01T12:01:00Z', event_type: 'ANALYST_NOTE', description: 'Reviewed evidence.' }],
      };
      await route.fulfill({ json: { status: 'success', incident: currentIncident } });
      return;
    }
    await route.continue();
  });

  await page.goto('/incidents');
  await expect(page.getByRole('heading', { name: 'Incident Workspace' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Synthetic investigation case' })).toBeVisible();
  await expect(page.getByText('ALT-E2E-1')).toBeVisible();

  await page.getByPlaceholder('Add a timeline note').fill('Reviewed evidence.');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Reviewed evidence.')).toBeVisible();
});
