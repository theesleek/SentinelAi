import { test, expect } from 'playwright/test';

test('Attack Graph renders persisted relationship evidence', async ({ page }) => {
  await page.route('**/*', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.resourceType() === 'document') {
      await route.continue();
      return;
    }
    if (request.method() === 'GET' && path.endsWith('/alerts')) {
      await route.fulfill({ json: { status: 'success', alerts: [{ alert_id: 'ALT-GRAPH', primary_entity_id: 'user-graph', severity: 'HIGH', risk_score: 80 }], total_count: 1 } });
      return;
    }
    if (request.method() === 'GET' && path.includes('/graph/neighborhood/')) {
      await route.fulfill({ json: {
        found: true,
        entity_id: 'user-graph',
        entity_type: 'user',
        risk_score: 80,
        neighbors: [{ entity_id: 'auth-service', entity_type: 'server', risk_score: 20, severity: 'INFO', event_ids: ['evt-graph'] }],
        edges: [{ source_id: 'user-graph', target_id: 'auth-service', relationship: 'logged_into', event_ids: ['evt-graph'], max_severity: 'HIGH', properties: { relationship_origin: 'derived' } }],
        node_count: 2,
        edge_count: 1,
      } });
      return;
    }
    if (request.method() === 'GET' && path.includes('/graph/entity/')) {
      await route.fulfill({ json: { found: true, entity_id: 'user-graph', entity_type: 'user', risk_score: 80, severity: 'HIGH', event_ids: ['evt-graph'], event_count: 1, neighbors: ['auth-service'] } });
      return;
    }
    await route.continue();
  });

  await page.goto('/graph');
  await expect(page.getByText('Attack Graph Intelligence')).toBeVisible();
  await expect(page.locator('input[placeholder="Search entity ID..."]')).toHaveValue('user-graph');
  await expect(page.getByText('logged_into')).toBeVisible();
});
