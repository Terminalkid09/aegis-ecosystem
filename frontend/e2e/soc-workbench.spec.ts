import { test, expect } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';

// SOC Workbench (Brain APIs 0036-0039) exercised against the real backend:
// correlation dry-run, scheduled hunting change detection and detection
// proposal lifecycle with mandatory corpus backtest on approval.
// No product API is mocked; created cases/queries are removed at the end.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

test.describe('SOC Workbench', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('correlation rules can be toggled and dry-run evaluated without recording', async ({ page }) => {
    await page.goto('/');
    await waitForAuthRecovery(page);
    const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const ruleName = `E2E correlation ${stamp}`;
    const created = await page.evaluate(async (name) => {
      const res = await fetch('/api/v1/soc/correlation/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          description: 'E2E correlation rule',
          severity: 'HIGH',
          entity_type: 'hostname',
          window_seconds: 300,
          stages: [{ field: 'process_name', operator: 'contains', value: 'powershell' }],
          enabled: true,
        }),
      });
      if (!res.ok) throw new Error(`correlation create failed: ${res.status} ${await res.text()}`);
      return res.json();
    }, ruleName);
    expect(created.id).toBeGreaterThan(0);

    await openPage(page, 'workbench');
    await expect(page.getByRole('heading', { name: /SOC Workbench/ })).toBeVisible({ timeout: 20000 });
    await expect(page.getByTestId('soc-panel-correlation')).toBeVisible();
    const row = page.getByRole('row', { name: new RegExp(ruleName) });
    await expect(row).toBeVisible({ timeout: 15000 });
    await expect(row).toContainText('enabled');
    await row.getByRole('button', { name: `Disable correlation rule ${ruleName} version 1` }).click();
    await expect(row).toContainText('disabled', { timeout: 15000 });

    await page.getByTestId('correlation-dry-run').click();
    const result = page.getByTestId('correlation-eval-result');
    await expect(result).toBeVisible({ timeout: 20000 });
    await expect(result).toContainText('dry-run · preview only');
    await expect(page.getByTestId('correlation-eval-error')).toHaveCount(0);
  });

  test('scheduled hunt runs a saved query and records a change note without automatic actions', async ({ page }) => {
    await page.goto('/');
    await waitForAuthRecovery(page);
    const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const queryName = `E2E hunt query ${stamp}`;
    const caseTitle = `E2E hunt case ${stamp}`;
    const scheduleName = `E2E hunt schedule ${stamp}`;
    const seeded = await page.evaluate(async ({ queryName, caseTitle, scheduleName }) => {
      const post = async (url: string, body: unknown) => {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!res.ok) throw new Error(`${url} failed: ${res.status} ${await res.text()}`);
        return res.json();
      };
      const query = await post('/api/v1/soc/saved-queries', {
        name: queryName,
        kind: 'search',
        params: { text: 'e2e', hours: 24, limit: 10 },
        is_shared: true,
      });
      const huntCase = await post('/api/v1/soc/hunting/cases', { title: caseTitle });
      const schedule = await post(`/api/v1/soc/hunting/cases/${huntCase.id}/schedules`, {
        saved_query_id: query.id,
        name: scheduleName,
        interval_seconds: 300,
        enabled: true,
      });
      return { queryId: query.id as number, caseId: huntCase.id as number, scheduleId: schedule.id as number };
    }, { queryName, caseTitle, scheduleName });

    try {
      await openPage(page, 'workbench');
      await expect(page.getByRole('heading', { name: /SOC Workbench/ })).toBeVisible({ timeout: 20000 });
      await page.getByRole('tab', { name: 'Scheduled Hunts' }).click();
      const caseSelect = page.getByLabel('Select hunting case');
      await expect(caseSelect).toBeEnabled({ timeout: 15000 });
      await caseSelect.selectOption(String(seeded.caseId));
      await expect(page.getByTestId('saved-query-form').or(page.getByText(queryName).first())).toBeVisible({ timeout: 15000 });
      await expect(page.getByText(queryName).first()).toBeVisible();
      const scheduleRow = page.getByRole('row', { name: new RegExp(scheduleName) });
      await expect(scheduleRow).toBeVisible({ timeout: 15000 });
      await page.getByRole('button', { name: `Run schedule ${seeded.scheduleId} now` }).click();
      const runResult = page.getByTestId('hunt-run-result');
      await expect(runResult).toBeVisible({ timeout: 20000 });
      await expect(runResult).toContainText(`Run result · schedule #${seeded.scheduleId}`);
      await expect(runResult).toContainText('change detected:');
      await expect(runResult).toContainText('Automatic suppression: false');
      await expect(runResult).toContainText('automatic actions: false');
      await expect(page.getByTestId('hunt-action-error')).toHaveCount(0);

      await page.getByTestId('hunt-run-due').click();
      await expect(page.getByTestId('hunt-run-due-result')).toBeVisible({ timeout: 20000 });
      await expect(page.getByTestId('hunt-action-error')).toHaveCount(0);
    } finally {
      await page.evaluate(async ({ caseId, queryId }) => {
        await fetch(`/api/v1/soc/hunting/cases/${caseId}`, { method: 'DELETE' });
        await fetch(`/api/v1/soc/saved-queries/${queryId}`, { method: 'DELETE' });
      }, { caseId: seeded.caseId, queryId: seeded.queryId });
    }
  });

  test('detection proposal requires backtest on approval and never mutates live rules', async ({ page }) => {
    await page.goto('/');
    await waitForAuthRecovery(page);
    const stamp = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const caseTitle = `E2E proposal case ${stamp}`;
    const proposalTitle = `E2E proposal ${stamp}`;
    const seeded = await page.evaluate(async ({ caseTitle, proposalTitle }) => {
      const post = async (url: string, body: unknown) => {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!res.ok) throw new Error(`${url} failed: ${res.status} ${await res.text()}`);
        return res.json();
      };
      const huntCase = await post('/api/v1/soc/hunting/cases', { title: caseTitle });
      const proposal = await post(`/api/v1/soc/hunting/cases/${huntCase.id}/proposals`, {
        title: proposalTitle,
        description: 'E2E advisory proposal',
        severity: 'MEDIUM',
        target_field: 'process_name',
        pattern: 'suspicious-.*',
      });
      return { caseId: huntCase.id as number, proposalId: proposal.id as number };
    }, { caseTitle, proposalTitle });

    try {
      await openPage(page, 'workbench');
      await expect(page.getByRole('heading', { name: /SOC Workbench/ })).toBeVisible({ timeout: 20000 });
      await page.getByRole('tab', { name: 'Detection Proposals' }).click();
      const caseSelect = page.getByLabel('Select hunting case');
      await expect(caseSelect).toBeEnabled({ timeout: 15000 });
      await caseSelect.selectOption(String(seeded.caseId));
      const proposalRow = page.getByRole('row', { name: new RegExp(proposalTitle) });
      await expect(proposalRow).toBeVisible({ timeout: 15000 });
      await proposalRow.click();
      const detail = page.getByTestId('proposal-detail');
      await expect(detail).toBeVisible({ timeout: 15000 });
      await expect(detail).toContainText(proposalTitle);

      // draft -> reviewed
      await page.getByTestId('proposal-transition-submit').click();
      await expect(page.getByTestId('proposal-transition-success')).toContainText('draft → reviewed', { timeout: 15000 });

      // reviewed -> approved requires the backtest report
      const nextStatus = page.getByLabel('Proposal next status');
      await expect(nextStatus).toHaveValue('approved', { timeout: 15000 });
      await page.getByLabel('Backtest corpus', { exact: true }).fill('corpus-e2e');
      await page.getByLabel('Backtest corpus SHA-256').fill('a'.repeat(64));
      await page.getByLabel('Backtest rule version').fill('proposal-v1');
      await page.getByLabel('Backtest tp').fill('8');
      await page.getByLabel('Backtest fp').fill('1');
      await page.getByLabel('Backtest fn').fill('1');
      await page.getByLabel('Backtest tn').fill('90');
      await page.getByTestId('proposal-transition-submit').click();
      await expect(page.getByTestId('proposal-transition-success')).toContainText('reviewed → approved', { timeout: 15000 });
      await expect(page.getByTestId('proposal-transition-success')).toContainText('live rule created/activated: false');

      const liveRuleNames = await page.evaluate(async () => {
        const res = await fetch('/api/v1/rules/');
        if (!res.ok) throw new Error(`rules list failed: ${res.status}`);
        const body = await res.json();
        return (Array.isArray(body) ? body : []).map((rule: { name?: string }) => String(rule.name ?? ''));
      });
      expect(liveRuleNames.some(name => name.includes(proposalTitle))).toBe(false);

      const transitions = await page.evaluate(async ({ caseId, proposalId }) => {
        const res = await fetch(`/api/v1/soc/hunting/cases/${caseId}/proposals/${proposalId}/transitions`);
        if (!res.ok) throw new Error(`transitions failed: ${res.status}`);
        return res.json();
      }, seeded);
      const statuses = (transitions.items ?? []).map((item: { to_status: string }) => item.to_status);
      expect(statuses).toEqual(['reviewed', 'approved']);
    } finally {
      await page.evaluate(async (caseId) => {
        await fetch(`/api/v1/soc/hunting/cases/${caseId}`, { method: 'DELETE' });
      }, seeded.caseId);
    }
  });
});
