/* K5 browser smoke on a disposable standalone Kraken instance (Edge + Playwright).
 * Args: baseUrl samplePath adminUser adminPass viewerUser viewerPass artifactsDir
 * Prints one JSON line prefixed with SMOKE_RESULT.
 */
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

async function main() {
  const [baseUrl, samplePath, adminUser, adminPass, viewerUser, viewerPass, artifactsDir] =
    process.argv.slice(2);
  const edgePath = process.env.EDGE_PATH || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
  fs.mkdirSync(artifactsDir, { recursive: true });
  const result = { checks: [], console_errors: [], page_errors: [], artifacts: {} };
  const browser = await chromium.launch({
    headless: true, executablePath: edgePath, args: ['--no-sandbox'],
  });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    const page = await context.newPage();
    page.on('console', (msg) => {
      if (msg.type() === 'error') result.console_errors.push(msg.text());
    });
    page.on('pageerror', (err) => result.page_errors.push(String(err)));

    // Login through the real login form.
    await page.goto(`${baseUrl}/login`, { waitUntil: 'domcontentloaded' });
    await page.fill('#username', adminUser);
    await page.fill('#password', adminPass);
    await Promise.all([
      page.waitForURL((url) => new URL(url).pathname === '/', { timeout: 15000 }),
      page.click('#login-btn'),
    ]);
    await page.waitForLoadState('networkidle');

    // Dashboard: stats, chart text equivalents, no panel error.
    await page.waitForFunction(
      () => document.getElementById('stat-total') && document.getElementById('stat-total').textContent !== '—',
      null, { timeout: 10000 },
    );
    const errorVisible = await page.locator('#dashboard-error').isVisible();
    const timelineText = await (async () => {
      await page.locator('details.chart-data summary').first().click();
      return page.locator('#timeline-chart-table').innerText();
    })();
    const countriesText = await (async () => {
      await page.locator('details.chart-data summary').nth(1).click();
      return page.locator('#countries-chart-table').innerText();
    })();
    const sensorsText = await (async () => {
      await page.locator('details.chart-data summary').nth(2).click();
      return page.locator('#sensors-chart-table').innerText();
    })();
    const canvasAria = await page.locator('#timelineChart').getAttribute('aria-label');
    result.checks.push({
      name: 'dashboard',
      ok: !errorVisible && !!canvasAria && timelineText.length > 0 && countriesText.length > 0 && sensorsText.length > 0,
      error_visible: errorVisible,
      canvas_aria: canvasAria,
      table_excerpts: [timelineText, countriesText, sensorsText].map((t) => t.slice(0, 180)),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'dashboard.png'), fullPage: false });

    // Events: timeline dialog loads redacted session timeline.
    await page.goto(`${baseUrl}/events`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.timeline-btn', { timeout: 10000 });
    await page.locator('.timeline-btn').first().click();
    await page.waitForSelector('#timeline-dialog[open]', { timeout: 5000 });
    await page.waitForFunction(
      () => {
        const body = document.getElementById('timeline-body');
        return body && body.innerText.includes('Ordering:');
      },
      null, { timeout: 5000 },
    );
    const timelineDialogText = await page.locator('#timeline-body').innerText();
    const timelineFlags = {
      has_masked_token: timelineDialogText.includes('API_TOKEN=***'),
      has_password_presence: timelineDialogText.includes('password present: yes'),
      no_token_secret: !timelineDialogText.includes('smoke-secret-value'),
      no_plain_password: !timelineDialogText.includes('smoke-password'),
      has_sensor_source: timelineDialogText.includes('Source: sensor'),
    };
    result.checks.push({
      name: 'events_timeline',
      ok: Object.values(timelineFlags).every(Boolean),
      flags: timelineFlags,
      excerpt: timelineDialogText.slice(0, 1500),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'timeline.png'), fullPage: false });
    await page.click('#timeline-close');

    // Analysis: upload C++ calculator and inspect the report dialog.
    await page.goto(`${baseUrl}/analysis`, { waitUntil: 'networkidle' });
    await page.setInputFiles('#analysis-file', samplePath);
    await page.click('#analysis-submit');
    await page.waitForSelector('.view-analysis', { timeout: 30000 });
    await page.locator('.view-analysis').first().click();
    await page.waitForSelector('#analysis-report-dialog[open]', { timeout: 5000 });
    const reportText = await page.locator('#analysis-report-body').innerText();
    const reportLower = reportText.toLowerCase();
    const reportFlags = {
      has_analysis_status: reportText.includes('Analysis status'),
      has_file_type: reportText.includes('File type'),
      has_source_cpp: reportText.includes('source_cpp'),
      has_complete: reportText.includes('complete'),
      has_coverage: /coverage and checks/i.test(reportText),
      has_no_indicator_text: reportText.includes('No indicator in the declared static checks.'),
      no_clean_word: !/\bclean\b/.test(reportLower),
      explicit_verdict: reportLower.includes('no_indicators_in_declared_checks'),
    };
    result.checks.push({
      name: 'analysis_report',
      ok: Object.values(reportFlags).every(Boolean),
      flags: reportFlags,
      excerpt: reportText.slice(0, 1500),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'analysis_report.png'), fullPage: false });
    await page.locator('#analysis-report-dialog button', { hasText: 'Close' }).click();

    // Operations: sensors tab + runner telemetry panel resolves (no infinite loading).
    await page.goto(`${baseUrl}/operations`, { waitUntil: 'networkidle' });
    await page.click('[data-tab="sensors"]');
    await page.waitForFunction(
      () => {
        const body = document.getElementById('sensor-telemetry-body');
        const status = document.getElementById('sensor-telemetry-status');
        return body && status && !body.innerText.includes('Loading sensor telemetry') && status.textContent !== 'loading';
      },
      null, { timeout: 10000 },
    );
    const telemetryText = await page.locator('#sensor-telemetry-body').innerText();
    const telemetryStatus = await page.locator('#sensor-telemetry-status').innerText();
    result.checks.push({
      name: 'operations_telemetry_panel',
      ok: telemetryText.length > 0 && !telemetryStatus.includes('loading'),
      status: telemetryStatus,
      excerpt: telemetryText.slice(0, 200),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'operations_sensors.png'), fullPage: false });

    for (const name of ['dashboard.png', 'timeline.png', 'analysis_report.png', 'operations_sensors.png']) {
      result.artifacts[name] = fs.statSync(path.join(artifactsDir, name)).size;
    }
    await context.close();

    // Viewer role in a separate browser context: UI loads, mutation API is 403.
    const viewerContext = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const viewerPage = await viewerContext.newPage();
    await viewerPage.goto(`${baseUrl}/login`, { waitUntil: 'domcontentloaded' });
    await viewerPage.fill('#username', viewerUser);
    await viewerPage.fill('#password', viewerPass);
    await Promise.all([
      viewerPage.waitForURL((url) => new URL(url).pathname === '/', { timeout: 15000 }),
      viewerPage.click('#login-btn'),
    ]);
    await viewerPage.waitForLoadState('domcontentloaded');
    await viewerPage.waitForFunction(
      () => document.getElementById('stat-total') && document.getElementById('stat-total').textContent !== '—',
      null, { timeout: 10000 },
    );
    const viewerMutationStatus = await viewerPage.evaluate(async () => {
      const token = localStorage.getItem('kraken_token');
      const fd = new FormData();
      fd.append('file', new Blob(['viewer-test'], { type: 'text/plain' }), 'viewer.txt');
      const res = await fetch('api/v1/ops/analysis-jobs', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
        body: fd,
      });
      return res.status;
    });
    const viewerTimelineStatus = await viewerPage.evaluate(async () => {
      const token = localStorage.getItem('kraken_token');
      const res = await fetch('api/v1/events/smoke-session-01/timeline', {
        headers: { Authorization: `Bearer ${token}` },
      });
      return res.status;
    });
    await viewerPage.goto(`${baseUrl}/analysis`, { waitUntil: 'domcontentloaded' });
    await viewerPage.waitForTimeout(1200);
    const viewerBodyText = await viewerPage.locator('body').innerText();
    result.checks.push({
      name: 'viewer_role',
      // Viewer has ops:read only: mutations and data reads are 403 (K1 RBAC).
      ok: viewerMutationStatus === 403 && viewerTimelineStatus === 403 && viewerBodyText.length > 0,
      upload_endpoint_status: viewerMutationStatus,
      timeline_endpoint_status: viewerTimelineStatus,
      analysis_page_has_permission_error: /permission|forbidden|not allowed|403/i.test(viewerBodyText),
    });
    await viewerContext.close();

    result.ok = result.checks.every((c) => c.ok) && result.page_errors.length === 0
      && result.console_errors.length === 0;
  } finally {
    await browser.close();
  }
  console.log('SMOKE_RESULT ' + JSON.stringify(result));
  process.exit(result.ok ? 0 : 2);
}

main().catch((err) => {
  console.error('SMOKE_FATAL', err && err.stack ? err.stack : String(err));
  process.exit(1);
});
