/* K5 browser smoke on a disposable standalone Kraken instance (Edge + Playwright).
 * Args: baseUrl samplePath adminUser adminPass viewerUser viewerPass artifactsDir
 * Prints one JSON line prefixed with SMOKE_RESULT.
 */
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

async function main() {
  const [baseUrl, samplePath, suspiciousPath, adminUser, adminPass, viewerUser, viewerPass, artifactsDir] =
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

    // Dashboard additions: attacker actions, consumption and camouflage panels.
    await page.locator('#actionsChart').scrollIntoViewIfNeeded();
    await page.waitForFunction(
      () => {
        const a = document.getElementById('actions-list');
        const c = document.getElementById('consumption-panel');
        const m = document.getElementById('camouflage-body');
        const v = document.getElementById('attacker-view-body');
        return a && c && m && v && !a.innerText.includes('Loading') && !c.innerText.includes('Loading')
          && !m.innerText.includes('Loading') && !v.innerText.includes('Loading');
      },
      null, { timeout: 10000 },
    );
    await page.waitForFunction(
      () => {
        const el = document.getElementById('actionsChart');
        const chart = el && window.Chart ? window.Chart.getChart(el) : null;
        return !!(chart && chart.data && chart.data.datasets[0] && chart.data.datasets[0].data.length > 0);
      },
      null, { timeout: 10000 },
    );
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const actionsText = await page.locator('#actions-list').innerText();
    const actionsChartAria = await page.locator('#actionsChart').getAttribute('aria-label');
    const actionsChartLive = await page.evaluate(() => {
      const el = document.getElementById('actionsChart');
      const chart = el && window.Chart ? window.Chart.getChart(el) : null;
      return !!(chart && chart.data && chart.data.datasets[0] && chart.data.datasets[0].data.length > 0);
    });
    const consumptionText = await page.locator('#consumption-panel').innerText();
    const camouflageText = await page.locator('#camouflage-body').innerText();
    const panelFlags = {
      has_chart: !!actionsChartAria,
      chart_instance_alive: actionsChartLive,
      has_seeded_action: actionsText.includes('203.0.113.77'),
      no_action_error: !/Could not load/i.test(actionsText),
      consumption_vm: /Disposable VM/i.test(consumptionText),
      consumption_sensors: /Container sensors/i.test(consumptionText),
      consumption_container_not_vm: /A container sensor is not a VM/i.test(consumptionText),
      camouflage_honest: /Camouflage is assessed, not guaranteed/i.test(camouflageText),
      camouflage_new_sensors: ['SMTP', 'MYSQL', 'REDIS'].every((s) => camouflageText.toUpperCase().includes(s)),
      camouflage_rdp_banner: /banner only/i.test(camouflageText),
      no_panel_errors: !/Could not load/i.test(consumptionText) && !/Could not load/i.test(camouflageText),
    };
    result.checks.push({
      name: 'dashboard_actions_consumption_camouflage',
      ok: Object.values(panelFlags).every(Boolean),
      flags: panelFlags,
      actions_excerpt: actionsText.slice(0, 180),
      consumption_excerpt: consumptionText.slice(0, 220),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'dashboard_actions.png'), fullPage: false });
    await page.locator('#camouflage-panel').scrollIntoViewIfNeeded();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await page.screenshot({ path: path.join(artifactsDir, 'dashboard_camouflage.png'), fullPage: false });
    const attackerText = await page.locator('#attacker-view-body').innerText();
    const attackerFlags = {
      has_hosts: /\b[a-z0-9-]+\.[a-z0-9-]+\.[a-z]{2,}\b/.test(attackerText) && /(ssh|redis|http|smb|mysql)/i.test(attackerText) && /File server|database|Postfix/i.test(attackerText),
      has_why: attackerText.includes("Perche' lo attacca"),
      has_mitre: attackerText.includes('T1033') && attackerText.includes('MITRE'),
      has_seeded_action: attackerText.includes('203.0.113.77'),
      has_explanation: attackerText.includes('Conferma con quali privilegi'),
      no_error: !/Could not load/i.test(attackerText),
    };
    result.checks.push({
      name: 'dashboard_attacker_view',
      ok: Object.values(attackerFlags).every(Boolean),
      flags: attackerFlags,
      excerpt: attackerText.slice(0, 240),
    });
    await page.locator('#attacker-view-panel').scrollIntoViewIfNeeded();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await page.screenshot({ path: path.join(artifactsDir, 'dashboard_attacker_view.png'), fullPage: false });

    // High-interaction VM telemetry panel: honest state, redacted serial and provenance.
    await page.locator('#vm-telemetry-panel').scrollIntoViewIfNeeded();
    await page.waitForFunction(
      () => {
        const body = document.getElementById('vm-telemetry-body');
        return body && !body.innerText.includes('Loading high-interaction VM telemetry');
      },
      null, { timeout: 10000 },
    );
    const vmTelemetryText = await page.locator('#vm-telemetry-body').innerText();
    const vmTelemetryFlags = {
      has_state: /ACTIVE|INACTIVE|UNAVAILABLE ON THIS HOST/.test(vmTelemetryText),
      has_profile: /high_interaction/.test(vmTelemetryText),
      serial_honest: /Serial excerpt:\s*(not available|redacted)/i.test(vmTelemetryText),
      no_guest_agent: /no guest agent/i.test(vmTelemetryText),
      correlation_not_linked: /not linked/i.test(vmTelemetryText),
      provenance_present: vmTelemetryText.includes('Observed') && vmTelemetryText.includes('Not observed'),
      no_error: !/Could not load/i.test(vmTelemetryText),
    };
    result.checks.push({
      name: 'dashboard_vm_telemetry',
      ok: Object.values(vmTelemetryFlags).every(Boolean),
      flags: vmTelemetryFlags,
      excerpt: vmTelemetryText.slice(0, 400),
    });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await page.screenshot({ path: path.join(artifactsDir, 'dashboard_vm_telemetry.png'), fullPage: false });

    // Events: timeline dialog opens from the keyboard and loads redacted session timeline.
    await page.goto(`${baseUrl}/events`, { waitUntil: 'networkidle' });
    await page.waitForFunction(() => {
      const body = document.getElementById('events-tbody');
      return !!(body && !body.innerText.includes('Loading'));
    }, null, { timeout: 10000 });
    if (!(await page.locator('.timeline-btn').count())) {
      const tbodyText = await page.locator('#events-tbody').innerText().catch(() => '');
      const errorText = await page.locator('#events-error').innerText().catch(() => '');
      throw new Error(`events timeline button missing: tbody=${tbodyText.slice(0, 300)} error=${errorText.slice(0, 300)}`);
    }
    await page.locator('.timeline-btn').first().focus();
    await page.keyboard.press('Enter');
    await page.waitForSelector('#timeline-dialog[open]', { timeout: 5000 });
    await page.waitForFunction(
      () => {
        const body = document.getElementById('timeline-body');
        return body && body.innerText.includes('Ordering:')
          && !!document.getElementById('timeline-vm-telemetry');
      },
      null, { timeout: 5000 },
    );
    const timelineDialogText = await page.locator('#timeline-body').innerText();
    const timelineVmText = await page.locator('#timeline-vm-telemetry').innerText();
    const timelineFlags = {
      has_masked_token: timelineDialogText.includes('API_TOKEN=***'),
      has_password_presence: timelineDialogText.includes('password present: yes'),
      no_token_secret: !timelineDialogText.includes('smoke-secret-value'),
      no_plain_password: !timelineDialogText.includes('smoke-password'),
      has_sensor_source: timelineDialogText.includes('Source: sensor'),
      has_observed_badge: timelineDialogText.toUpperCase().includes('CONTEXT[OBSERVED]')
        && timelineDialogText.includes('observed input from the sensor'),
      has_simulated_badge: timelineDialogText.toUpperCase().includes('RESPONSE[SIMULATED]')
        && timelineDialogText.includes('simulated response/output — not execution evidence'),
      has_vm_block: timelineDialogText.includes('High-interaction VM correlation'),
      vm_status_unavailable: timelineVmText.toLowerCase().includes('unavailable'),
      vm_no_active_note: timelineVmText.includes('no active high-interaction VM correlation is available for this session'),
      vm_serial_not_attached: /Serial excerpt not attached: (no active high-interaction VM|high-interaction VM not available on this host)/.test(timelineVmText),
      vm_no_host_path: !/\/tmp\/|\/srv\/|base_image|overlay\.qcow2/.test(timelineVmText),
    };
    const timelineLabelled = (await page.locator('#timeline-dialog').getAttribute('aria-labelledby')) === 'timeline-title';
    result.checks.push({
      name: 'events_timeline',
      ok: Object.values(timelineFlags).every(Boolean) && timelineLabelled,
      flags: timelineFlags,
      dialog_labelled_by_title: timelineLabelled,
      excerpt: timelineDialogText.slice(0, 1500),
      vm_excerpt: timelineVmText.slice(0, 600),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'timeline.png'), fullPage: false });
    await page.locator('#timeline-vm-telemetry').scrollIntoViewIfNeeded();
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await page.screenshot({ path: path.join(artifactsDir, 'timeline_vm.png'), fullPage: false });
    // Candidate rendering path (live browser, injected payload): escaping and
    // absence of host paths/secret values must hold in the real DOM.
    const candidateRender = await page.evaluate(() => {
      if (typeof window.renderVmTelemetry !== 'function') return { available: false };
      const host = document.createElement('div');
      host.id = 'smoke-vm-candidate';
      host.innerHTML = window.renderVmTelemetry({
        status: 'candidate',
        correlated: true,
        confidence: 'candidate',
        match_basis: ['time_window_overlap', 'guest_port_match'],
        note: 'candidate correlation only: <img src=x onerror=1>',
        vm: {
          vm_id: 'vm-0123456789ab<img src=x onerror=1>',
          guest_port: 22,
          port: 43210,
          forwards: [{ host: '127.0.0.1', port: 43210, guest_port: 22 }],
          base_image: '/tmp/private/base.qcow2',
        },
        serial: {
          available: true,
          bytes: 40,
          returned_bytes: 40,
          tail: 'login: password=***\n<svg onload=1>',
          redacted: true,
          redaction: 'best-effort redaction',
        },
        provenance: {
          observed: ['bounded guest serial console excerpt'],
          inferred: ['candidate link from time_window_overlap'],
          not_observed: ['attacker identity on the VM guest'],
        },
      });
      document.body.appendChild(host);
      const text = host.innerText;
      const result = {
        available: true,
        has_heading: text.includes('High-interaction VM correlation'),
        has_status: text.toLowerCase().includes('candidate'),
        has_candidate_note: text.includes('Candidate link only: shared time window and guest-port match.'),
        has_match_basis: text.includes('time_window_overlap, guest_port_match'),
        has_redacted_serial: text.includes('Serial excerpt (redacted)') && text.includes('password=***'),
        has_provenance: text.includes('VM provenance — observed')
          && text.includes('VM provenance — inferred') && text.includes('VM provenance — not observed'),
        no_host_path: !/\/tmp\/private|base_image|overlay\.qcow2/.test(text),
        escaped: host.querySelectorAll('img, svg').length === 0
          && text.includes('<img src=x onerror=1>'),
      };
      host.remove();
      return result;
    });
    result.checks.push({
      name: 'events_timeline_vm_candidate_render',
      ok: candidateRender.available && Object.entries(candidateRender)
        .filter(([key]) => key !== 'available').every(([, value]) => value === true),
      flags: candidateRender,
    });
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

    // Events: redacted session detail dialog and additive context filter.
    await page.locator('.detail-btn').first().focus();
    await page.keyboard.press('Enter');
    await page.waitForSelector('#detail-dialog[open]', { timeout: 5000 });
    await page.waitForFunction(
      () => {
        const body = document.getElementById('detail-body');
        return body && body.innerText.includes('Credentials (presence only)');
      },
      null, { timeout: 5000 },
    );
    const detailText = await page.locator('#detail-body').innerText();
    const detailApiProbe = await page.evaluate(async () => {
      const token = localStorage.getItem('kraken_token');
      const res = await fetch('api/v1/events/smoke-session-01', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const text = await res.text();
      return {
        status: res.status,
        has_artifact_metadata: text.includes('smoke-artifact.bin') && text.includes('"size":42'),
        path_leaked: text.includes('/srv/kraken/private'),
        has_context_field: text.includes('"context":"sensor"'),
        no_token_secret: !text.includes('smoke-secret-value'),
      };
    });
    const detailFlags = {
      has_password_presence: detailText.includes('password present: yes'),
      has_ntlm_presence: detailText.includes('NTLM hash present: no'),
      has_redacted_command: detailText.includes('API_TOKEN=***'),
      has_context: /context/i.test(detailText) && /\bsensor\b/i.test(detailText),
      has_artifacts_section: detailText.includes('Artifacts (metadata only)'),
      has_artifact_metadata: detailText.includes('smoke-artifact.bin') && detailText.includes('42 bytes'),
      has_redaction_note: detailText.includes('Commands are redacted at ingest'),
      has_observed_badge: detailText.toUpperCase().includes('INPUT[OBSERVED]')
        && detailText.includes('observed input from the sensor'),
      has_simulated_badge: detailText.toUpperCase().includes('RESPONSE[SIMULATED]')
        && detailText.includes('simulated response/output — not execution evidence'),
      no_token_secret: !detailText.includes('smoke-secret-value'),
      no_plain_password: !detailText.includes('smoke-password'),
      no_artifact_path: !detailText.includes('/srv/kraken/private'),
    };
    const detailLabelled = (await page.locator('#detail-dialog').getAttribute('aria-labelledby')) === 'detail-title';
    result.checks.push({
      name: 'events_detail_dialog',
      ok: Object.values(detailFlags).every(Boolean) && detailLabelled
        && detailApiProbe.status === 200 && detailApiProbe.has_artifact_metadata
        && !detailApiProbe.path_leaked && detailApiProbe.has_context_field
        && detailApiProbe.no_token_secret,
      flags: detailFlags,
      api_probe: detailApiProbe,
      dialog_labelled_by_title: detailLabelled,
      excerpt: detailText.slice(0, 1200),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'events_detail.png'), fullPage: false });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('detail-dialog').open, null, { timeout: 5000 });

    await page.selectOption('#filter-context', 'lab');
    await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/events/') && r.url().includes('context=lab') && r.status() === 200,
        { timeout: 10000 },
      ),
      page.click('#apply-filters'),
    ]);
    await page.waitForFunction(
      () => document.getElementById('events-tbody').innerText.includes('No events found.'),
      null, { timeout: 10000 },
    );
    await page.click('#reset-filters');
    await page.waitForFunction(
      () => document.getElementById('events-tbody').innerText.includes('203.0.113.77'),
      null, { timeout: 10000 },
    );
    result.checks.push({
      name: 'events_context_filter',
      ok: true,
      checked: 'context=lab returns no sensor fixture rows; reset restores the seeded sensor event',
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
    const explanationVisible = await page.locator('[data-testid="analysis-explanation"]').isVisible();
    const explanationText = await page.locator('[data-testid="analysis-explanation"]').innerText();
    const reportDialogLabelled = (await page.locator('#analysis-report-dialog').getAttribute('aria-labelledby')) === 'analysis-report-title';
    const reportFlags = {
      has_analysis_status: /analysis status/i.test(reportText),
      has_verdict: reportText.includes('Verdict'),
      has_file_type: /file type/i.test(reportText),
      has_source_cpp: reportText.includes('source_cpp'),
      has_complete: reportText.includes('complete'),
      has_coverage: /coverage and checks/i.test(reportText),
      has_checks: /Checks \(/i.test(reportText),
      has_no_indicator_text: /no indicators in declared checks/i.test(reportText) && /not a benign verdict/i.test(reportText),
      has_explanation: explanationVisible && explanationText.includes('Explanation:') && /declared static checks found no suspicious/i.test(explanationText) && /not an antivirus verdict/i.test(explanationText),
      no_clean_word: !/\bclean\b/.test(reportLower),
      explicit_verdict: /no indicators in declared checks/i.test(reportText),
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

    // Second upload: suspicious JSON must show finding descriptions, explanation and formula.
    await page.setInputFiles('#analysis-file', suspiciousPath);
    await page.click('#analysis-submit');
    await page.waitForFunction(() => {
      const row = [...document.querySelectorAll('#analysis-body tr')]
        .find((r) => r.innerText.includes('suspicious.json'));
      return !!(row && row.querySelector('.view-analysis'));
    }, null, { timeout: 30000 });
    const suspiciousRow = page.locator('#analysis-body tr', { hasText: 'suspicious.json' }).first();
    await suspiciousRow.locator('.view-analysis').focus();
    await page.keyboard.press('Enter');
    await page.waitForSelector('#analysis-report-dialog[open]', { timeout: 5000 });
    const suspiciousText = await page.locator('#analysis-report-body').innerText();
    const suspiciousFlags = {
      has_source_json: suspiciousText.includes('source_json'),
      has_indicators_verdict: /indicators observed/i.test(suspiciousText),
      has_explanation: suspiciousText.includes('Explanation:') && /indicator\(s\) found/i.test(suspiciousText),
      has_finding_description: suspiciousText.includes('Serialized command or script interpreter reference'),
      has_formula: suspiciousText.includes('Formula:') && suspiciousText.includes('min(100'),
      has_raw_and_capped: suspiciousText.includes('raw_score=71') && suspiciousText.includes('capped=false'),
      has_score: /71\/100/.test(suspiciousText),
      has_band: /band high/i.test(suspiciousText),
      has_risk_explanation: /Multi-signal bonus/i.test(suspiciousText) && suspiciousText.includes('not an antivirus verdict'),
      has_severity_contributor: suspiciousText.includes('severity=high'),
      no_clean_word: !/\bclean\b/i.test(suspiciousText),
    };
    result.checks.push({
      name: 'analysis_suspicious_explanation_and_formula',
      ok: Object.values(suspiciousFlags).every(Boolean),
      flags: suspiciousFlags,
      excerpt: suspiciousText.slice(0, 1200),
    });
    await page.screenshot({ path: path.join(artifactsDir, 'analysis_report_formula.png'), fullPage: false });
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('analysis-report-dialog').open, null, { timeout: 5000 });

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

    for (const name of ['dashboard.png', 'dashboard_actions.png', 'dashboard_camouflage.png', 'dashboard_attacker_view.png', 'dashboard_vm_telemetry.png', 'timeline.png', 'timeline_vm.png', 'events_detail.png', 'analysis_report.png', 'analysis_report_formula.png', 'operations_sensors.png']) {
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
    const viewerVmTelemetryStatus = await viewerPage.evaluate(async () => {
      const token = localStorage.getItem('kraken_token');
      const res = await fetch('api/v1/ops/deception/vm/telemetry', {
        headers: { Authorization: `Bearer ${token}` },
      });
      return res.status;
    });
    await viewerPage.waitForFunction(
      () => {
        const body = document.getElementById('vm-telemetry-body');
        return body && body.innerText.includes('requires the analyst role');
      },
      null, { timeout: 10000 },
    );
    const viewerVmNotice = await viewerPage.locator('#vm-telemetry-body').innerText();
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
      ok: viewerMutationStatus === 403 && viewerTimelineStatus === 403 && viewerVmTelemetryStatus === 403
        && viewerBodyText.length > 0 && /requires the analyst role/i.test(viewerVmNotice)
        && /permission|forbidden|not allowed|403/i.test(viewerErrorText),
      upload_endpoint_status: viewerMutationStatus,
      timeline_endpoint_status: viewerTimelineStatus,
      vm_telemetry_endpoint_status: viewerVmTelemetryStatus,
      vm_telemetry_notice: viewerVmNotice.slice(0, 200),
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
