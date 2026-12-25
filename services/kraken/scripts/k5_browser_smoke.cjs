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

    // Events: timeline dialog opens from the keyboard and loads redacted session timeline.
    await page.goto(`${baseUrl}/events`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.timeline-btn', { timeout: 10000 });
    await page.locator('.timeline-btn').first().focus();
    await page.keyboard.press('Enter');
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
    const timelineLabelled = (await page.locator('#timeline-dialog').getAttribute('aria-labelledby')) === 'timeline-title';
    result.checks.push({
      name: 'events_timeline',
      ok: Object.values(timelineFlags).every(Boolean) && timelineLabelled,
      flags: timelineFlags,
      dialog_labelled_by_title: timelineLabelled,
      excerpt: timelineDialogText.slice(0, 1500),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'timeline.png'), fullPage: false });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('timeline-dialog').open, null, { timeout: 5000 });
    const timelineFocusReturned = await page.evaluate(
      () => !!(document.activeElement && document.activeElement.classList.contains('timeline-btn')),
    );
    result.checks.push({
      name: 'events_timeline_keyboard_close',
      ok: timelineFocusReturned,
      escape_closed: true,
      focus_returned_to_opener: timelineFocusReturned,
    });

    // Analysis: upload C++ calculator and inspect the report dialog.
    await page.goto(`${baseUrl}/analysis`, { waitUntil: 'networkidle' });
    await page.setInputFiles('#analysis-file', samplePath);
    await page.click('#analysis-submit');
    await page.waitForSelector('.view-analysis', { timeout: 30000 });
    await page.locator('.view-analysis').first().focus();
    await page.keyboard.press('Enter');
    await page.waitForSelector('#analysis-report-dialog[open]', { timeout: 5000 });
    const reportText = await page.locator('#analysis-report-body').innerText();
    const reportLower = reportText.toLowerCase();
    const reportDialogLabelled = (await page.locator('#analysis-report-dialog').getAttribute('aria-labelledby')) === 'analysis-report-title';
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
      ok: Object.values(reportFlags).every(Boolean) && reportDialogLabelled,
      flags: reportFlags,
      dialog_labelled_by_title: reportDialogLabelled,
      excerpt: reportText.slice(0, 1500),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'analysis_report.png'), fullPage: false });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('analysis-report-dialog').open, null, { timeout: 5000 });
    const reportFocusReturned = await page.evaluate(
      () => !!(document.activeElement && document.activeElement.classList.contains('view-analysis')),
    );

    // Operations: skip link, keyboard tabs, accessible semantics, telemetry panel.
    await page.goto(`${baseUrl}/operations`, { waitUntil: 'networkidle' });
    await page.waitForFunction(
      () => {
        const body = document.getElementById('campaigns-body');
        return body && !body.innerText.includes('Loading');
      },
      null, { timeout: 10000 },
    );
    await page.evaluate(() => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); });
    await page.keyboard.press('Tab');
    const skipLink = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || !el.classList.contains('skip-link')) return { focused: false };
      const rect = el.getBoundingClientRect();
      return { focused: true, top: Math.round(rect.top), text: el.textContent.trim() };
    });
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => window.location.hash === '#main-content', null, { timeout: 5000 });
    const skipTarget = await page.evaluate(() => ({
      active_id: document.activeElement && document.activeElement.id,
      hash: window.location.hash,
    }));
    result.checks.push({
      name: 'skip_link',
      ok: skipLink.focused && skipLink.top >= 0 && skipTarget.active_id === 'main-content' && skipTarget.hash === '#main-content',
      skip_link: skipLink,
      target: skipTarget,
    });

    const semanticTabs = await page.evaluate(() => {
      const tabs = Array.from(document.querySelectorAll('#ops-tabs [role="tab"]'));
      const ok = tabs.length === 5 && tabs.every((tab) => {
        const panel = document.getElementById(tab.getAttribute('aria-controls') || '');
        return tab.id && (tab.getAttribute('aria-selected') === 'true' || tab.getAttribute('aria-selected') === 'false')
          && (tab.getAttribute('tabindex') === '0' || tab.getAttribute('tabindex') === '-1')
          && panel && panel.getAttribute('role') === 'tabpanel'
          && panel.getAttribute('aria-labelledby') === tab.id
          && panel.hasAttribute('hidden') === (tab.getAttribute('aria-selected') !== 'true');
      });
      const errorBoxes = Array.from(document.querySelectorAll('[id^="ops-panel-"][id$="-error"]'));
      return { ok, count: tabs.length, error_boxes: errorBoxes.length, errors_hidden: errorBoxes.every((el) => el.classList.contains('hidden')) };
    });
    await page.locator('#ops-tab-campaigns').focus();
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ops-tab-sensors', null, { timeout: 5000 });
    const tabState = async () => page.evaluate(() => {
      const button = document.getElementById('ops-tab-sensors');
      const panel = document.getElementById('ops-panel-sensors');
      const campaignsPanel = document.getElementById('ops-panel-campaigns');
      const selected = document.querySelector('#ops-tabs [aria-selected="true"]');
      return {
        active: document.activeElement && document.activeElement.id,
        selected: selected && selected.id,
        sensors_selected: button.getAttribute('aria-selected'),
        sensors_tabindex: button.getAttribute('tabindex'),
        sensors_hidden: panel.hasAttribute('hidden'),
        campaigns_hidden: campaignsPanel.hasAttribute('hidden'),
      };
    });
    const stateAfterRight = await tabState();
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ops-tab-topologies', null, { timeout: 5000 });
    const activeAfterRight = await page.evaluate(() => document.activeElement.id);
    await page.keyboard.press('End');
    await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ops-tab-samples', null, { timeout: 5000 });
    const activeAfterEnd = await page.evaluate(() => document.activeElement.id);
    await page.keyboard.press('Home');
    await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ops-tab-campaigns', null, { timeout: 5000 });
    const activeAfterHome = await page.evaluate(() => document.activeElement.id);
    await page.keyboard.press('ArrowLeft');
    await page.waitForFunction(() => document.activeElement && document.activeElement.id === 'ops-tab-samples', null, { timeout: 5000 });
    const activeAfterWrap = await page.evaluate(() => document.activeElement.id);
    await page.locator('#ops-tab-campaigns').focus();
    await page.keyboard.press('ArrowRight');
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
      name: 'operations_tabs_keyboard',
      ok: semanticTabs.ok && semanticTabs.error_boxes === 5 && semanticTabs.errors_hidden
        && stateAfterRight.active === 'ops-tab-sensors' && stateAfterRight.selected === 'ops-tab-sensors'
        && stateAfterRight.sensors_selected === 'true' && stateAfterRight.sensors_tabindex === '0'
        && stateAfterRight.sensors_hidden === false && stateAfterRight.campaigns_hidden === true
        && activeAfterRight === 'ops-tab-topologies' && activeAfterEnd === 'ops-tab-samples'
        && activeAfterHome === 'ops-tab-campaigns' && activeAfterWrap === 'ops-tab-samples',
      semantics: semanticTabs,
      after_arrow_right: stateAfterRight,
      active_after_arrow_right: activeAfterRight,
      active_after_end: activeAfterEnd,
      active_after_home: activeAfterHome,
      active_after_wrap_left: activeAfterWrap,
    });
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
    await viewerPage.waitForFunction(
      () => {
        const el = document.getElementById('analysis-error');
        return el && !el.classList.contains('hidden') && el.innerText.trim().length > 0;
      },
      null, { timeout: 10000 },
    );
    const viewerBodyText = await viewerPage.locator('body').innerText();
    const viewerErrorText = await viewerPage.locator('#analysis-error').innerText();
    result.checks.push({
      name: 'viewer_role',
      // Viewer has ops:read only: mutations and data reads are 403 (K1 RBAC).
      ok: viewerMutationStatus === 403 && viewerTimelineStatus === 403 && viewerBodyText.length > 0
        && /permission|forbidden|not allowed|403/i.test(viewerErrorText),
      upload_endpoint_status: viewerMutationStatus,
      timeline_endpoint_status: viewerTimelineStatus,
      analysis_error_text: viewerErrorText.slice(0, 200),
      analysis_page_has_permission_error: /permission|forbidden|not allowed|403/i.test(viewerErrorText),
      report_escape_focus_returned: reportFocusReturned,
    });
    await viewerContext.close();

    result.checks.push({ name: 'analysis_report_keyboard_close', ok: reportFocusReturned, focus_returned_to_opener: reportFocusReturned });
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
