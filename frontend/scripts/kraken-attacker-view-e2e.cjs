/*
 * Browser check for the Attacker View panel in the Aegis frontend Kraken page.
 * Runs against an isolated Vite dev server with Playwright route mocks; it does
 * not touch the shared Aegis/Brain stack.
 *
 * Start the dev server first (port 5200; full URL avoids Git Bash /api path
 * conversion):
 *   VITE_API_URL=http://127.0.0.1:5200/api/v1 npx vite --host 127.0.0.1 \
 *     --port 5200 --strictPort
 * Then from frontend/:
 *   node scripts/kraken-attacker-view-e2e.cjs
 */
const fs = require('fs');
const path = require('path');
const { chromium } = require('../node_modules/playwright');

const ROOT = path.resolve(__dirname, '../..');
const ART_DIR = process.env.E2E_ART_DIR || path.join(ROOT, 'docs/benchmarks/5.0/raw/ui-2026-12-31');
const OUT_JSON = process.env.E2E_OUT_JSON || path.join(ROOT, 'docs/benchmarks/5.0/raw/kraken-frontend-attacker-view-2026-12-31.json');
const BASE = process.env.E2E_FRONTEND_BASE || 'http://127.0.0.1:5200';

(async () => {
  const checks = [];
  const consoleErrors = [];
  const pageErrors = [];
  const apiCalls = [];
  const result = {
    started_at: new Date().toISOString(),
    base_url: BASE,
    viewport: { width: 1440, height: 1800 },
    mocked_api: true,
    repro: 'cd frontend && VITE_API_URL=http://127.0.0.1:5200/api/v1 npx vite --host 127.0.0.1 --port 5200 --strictPort ; node scripts/kraken-attacker-view-e2e.cjs',
    note: 'Frontend Vite dev server on isolated port with Playwright route mocks; no shared Aegis/Brain stack touched. Requires Microsoft Edge (Playwright executablePath) and a free port 5200.',
    script: 'frontend/scripts/kraken-attacker-view-e2e.cjs',
    checks,
    console_errors: consoleErrors,
    page_errors: pageErrors,
    api_calls: apiCalls,
    ok: false,
  };
  let browser;
  let exitCode = 2;
  try {
    browser = await chromium.launch({
      executablePath: process.env.E2E_EDGE_PATH || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
      headless: true,
    });
    result.browser_version = browser.version();
    const context = await browser.newContext({ viewport: result.viewport, colorScheme: 'dark' });
    const page = await context.newPage();
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });
    page.on('pageerror', err => pageErrors.push(String(err)));

    await page.addInitScript(() => {
      class StubWebSocket {
        constructor(url) { this.url = url; this.readyState = 3; }
        send() {}
        close() {}
        addEventListener() {}
        removeEventListener() {}
      }
      // Hooks open overview/alert websockets; the mocked page has no backend.
      window.WebSocket = StubWebSocket;
    });

    const now = new Date().toISOString();
    const user = { id: 7, username: 'e2e', email: 'e2e@example.invalid', role: 'admin' };
    // Brain parser shape: extra.kraken.sensor/context are the normalised sensor
    // and provenance fields; process_name may be the first token of a command.
    const overview = {
      sso_enabled: true,
      kraken_ui: '/kraken/',
      stats: { events: 4, unique_source_ips: 2, deception_alerts: 1, open_deception_alerts: 1, incidents: 0 },
      events: [
        {
          id: 1, time: now, src_ip: '203.0.113.77', process_name: 'nmap', category: 'intrusion_attempt',
          message: 'nmap -sV 203.0.113.10', severity: 'high', event_id: 'recon-nmap-1',
          command_line: 'nmap -sV 203.0.113.10', user: 'root', protocol: 'ssh',
          extra: { kraken: { sensor: 'ssh', context: 'sensor', session_id: 'sess-1' } },
        },
        {
          id: 2, time: now, src_ip: '203.0.113.77', process_name: 'uname', category: 'intrusion_attempt',
          message: 'whoami; uname -a; cat /etc/passwd', severity: 'medium', event_id: 'discovery-1',
          command_line: 'whoami; uname -a; cat /etc/passwd', user: 'root', protocol: 'ssh',
          extra: { kraken: { sensor: 'ssh', context: 'sensor', session_id: 'sess-2' } },
        },
        {
          id: 3, time: now, src_ip: '198.51.100.4', process_name: 'POST', category: 'credential',
          message: 'POST /login admin:admin', severity: 'high', event_id: 'web-login-1',
          command_line: 'POST /login', user: 'admin', protocol: 'http',
          extra: { kraken: { sensor: 'http', context: 'lab', session_id: 'sess-3' } },
        },
        {
          id: 4, time: now, src_ip: '198.51.100.4', process_name: 'whoami', category: 'intrusion_attempt',
          message: 'whoami', severity: 'low', event_id: 'legacy-1',
          command_line: 'whoami', user: 'admin', protocol: 'ftp',
        },
      ],
      alerts: [],
      incidents: [],
    };

    const apiHandler = async route => {
      const req = route.request();
      const url = new URL(req.url());
      const p = url.pathname;
      if (!p.startsWith('/api/v1/') && !p.startsWith('/kraken/api/')) return route.continue();
      apiCalls.push(`${req.method()} ${p}`);
      const origin = req.headers()['origin'] || new URL(BASE).origin;
      const cors = {
        'access-control-allow-origin': origin,
        'access-control-allow-credentials': 'true',
        'access-control-allow-methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
        'access-control-allow-headers': 'content-type,authorization,x-requested-with',
      };
      if (req.method() === 'OPTIONS') return route.fulfill({ status: 204, headers: cors, body: '' });
      const json = (body, status = 200) => route.fulfill({
        status,
        contentType: 'application/json',
        headers: cors,
        body: JSON.stringify(body),
      });
      if (p === '/api/v1/auth/me') return json(user);
      if (p === '/api/v1/auth/config') return json({ self_service: false, oidc: false, oidc_enabled: false });
      if (p === '/api/v1/deception/overview') return json(overview);
      if (p === '/kraken/api/v1/health') return json({ status: 'ok' });
      if (p === '/api/v1/auth/refresh') return json({}, 401);
      return json({});
    };
    await page.route('**/api/v1/**', apiHandler);
    await page.route('**/kraken/api/**', apiHandler);

    await page.goto(`${BASE}/#kraken`, { waitUntil: 'domcontentloaded', timeout: 60000 });
    const panel = page.getByTestId('kraken-attacker-view-panel');
    await panel.waitFor({ state: 'visible', timeout: 120000 });
    await page.waitForTimeout(500);

    const panelText = await panel.innerText();
    const push = (name, ok, detail) => checks.push({ name, ok, detail });
    push('heading_kraken', await page.getByRole('heading', { name: /Kraken Deception/ }).isVisible(), 'Kraken Deception page heading visible');
    push('panel_visible', await panel.isVisible(), 'data-testid=kraken-attacker-view-panel visible');
    push('panel_title', panelText.includes('Attacker view: what the attacker sees'), 'Attacker view heading present');
    for (const host of ['srv-app01.acme.local', 'cache01.acme.local', 'FILESERVER01', 'ws-fin-014.acme.local']) {
      push(`host_${host}`, panelText.includes(host), `profile host ${host} rendered`);
    }
    push('nine_profiles', ['SSH', 'HTTP', 'FTP', 'Telnet', 'SMB', 'RDP', 'SMTP', 'MySQL', 'Redis'].every(s => panelText.includes(s)), '9 sensor profiles present');
    push('why_targeted', panelText.includes('Why targeted:') && panelText.includes('What it sees:'), 'explanation labels rendered');
    push('action_scan', panelText.includes('Active scanning') && panelText.includes('T1595'), 'nmap event interpreted as Active scanning T1595');
    push('action_discovery', panelText.includes('System discovery') && panelText.includes('T1033'), 'whoami/uname event interpreted as System discovery T1033');
    push('action_redacted_source', panelText.includes('203.0.113.77'), 'seeded event source rendered');
    const tableText = await page.locator('[data-testid="kraken-events-table"]').innerText();
    const chartSvg = await page.locator('[data-testid="kraken-activity-panel"] .recharts-surface').first().textContent();
    push('sensor_chart_uses_kraken_sensor',
      (chartSvg || '').includes('SSH') && (chartSvg || '').includes('HTTP') && (chartSvg || '').includes('FTP')
        && !/NMAP|UNAME|POST|WHOAMI/i.test(chartSvg || ''),
      'sensor chart derives sensor from extra.kraken.sensor / protocol, not process_name');
    push('table_sensor_labels', tableText.includes('SSH') && tableText.includes('HTTP') && tableText.includes('FTP'),
      'event table shows SSH, HTTP and FTP sensor labels');
    push('context_badges_sensor_lab_unknown',
      panelText.includes('SENSOR') && panelText.includes('LAB') && panelText.includes('UNKNOWN'),
      'context badges SENSOR, LAB and UNKNOWN rendered');
    push('context_hint_rendered', panelText.includes('Context badge: SENSOR = captured by a decoy sensor'),
      'context legend explains SENSOR, LAB and UNKNOWN');
    const pageText = await page.locator('body').innerText();
    push('kraken_ui_handoff_note',
      pageText.includes('unified session timelines') && pageText.includes('candidate VM serial correlation'),
      'page states that unified timelines and candidate VM serial correlation stay in the Kraken UI');
    await page.locator('[data-testid="kraken-events-table"] tbody tr').nth(2).click();
    const detail = page.getByTestId('kraken-event-detail');
    await detail.waitFor({ state: 'visible', timeout: 10000 });
    const detailText = await detail.innerText();
    push('detail_sensor_context_from_extra',
      detailText.includes('Sensor: HTTP') && detailText.includes('Context: LAB') && detailText.includes('Process: POST'),
      'selected event detail shows Sensor: HTTP and Context: LAB from extra.kraken');
    push('detail_no_credentials', !/password|secret/i.test(detailText),
      'Aegis selected-event detail exposes no credentials');
    push('no_page_error', pageErrors.length === 0, `page errors: ${pageErrors.length}`);
    push('no_console_error', consoleErrors.length === 0, `console errors: ${consoleErrors.length}`);

    fs.mkdirSync(ART_DIR, { recursive: true });
    const shot = path.join(ART_DIR, 'frontend_kraken_attacker_view.png');
    await panel.scrollIntoViewIfNeeded();
    await page.screenshot({ path: shot, fullPage: true });
    result.screenshot = path.relative(ROOT, shot).replace(/\\/g, '/');
    result.panel_text_excerpt = panelText.slice(0, 900);
    result.debug_chart_svg_text = chartSvg;
    result.ok = checks.every(c => c.ok);
    result.finished_at = new Date().toISOString();
    fs.writeFileSync(OUT_JSON, JSON.stringify(result, null, 2) + '\n');
    console.log(JSON.stringify({ ok: result.ok, checks: checks.map(c => `${c.name}:${c.ok}`), console_errors: consoleErrors, page_errors: pageErrors, screenshot: result.screenshot }, null, 2));
    exitCode = result.ok ? 0 : 1;
  } catch (err) {
    console.error(err && err.stack || err);
    exitCode = 2;
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
  process.exit(exitCode);
})().catch(err => { console.error(err && err.stack || err); process.exit(3); });
