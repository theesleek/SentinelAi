import { test, expect } from 'playwright/test';

test('Copilot renders a grounded response and evidence records', async ({ page }) => {
  await page.route('**/*', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.resourceType() !== 'document' && path.includes('/copilot/query')) {
      await route.fulfill({
        json: {
          status: 'success',
          answer: 'Grounded answer for ALT-E2E.',
          context_status: 'CONTEXT_AVAILABLE',
          provider_status: 'AVAILABLE',
          sources: ['Alert:ALT-E2E'],
          evidence: [{ kind: 'alert', record_id: 'ALT-E2E', summary: 'Synthetic alert evidence.' }],
          relevant_alert_ids: ['ALT-E2E'],
          relevant_event_ids: ['evt-E2E'],
          relevant_entity_ids: [],
          relevant_incident_ids: [],
          relevant_graph_paths: [],
        },
      });
      return;
    }
    await route.continue();
  });

  await page.goto('/copilot');
  await expect(page.getByText('AI Security Copilot')).toBeVisible();
  const input = page.getByPlaceholder('Query intelligence database...');
  await input.fill('Review ALT-E2E');
  await input.press('Enter');
  await expect(page.getByText('Grounded answer for ALT-E2E.')).toBeVisible();
  await expect(page.getByText('Synthetic alert evidence.')).toBeVisible();
});
