// Real-browser check for the disposable flow E2E. The page is opened inside
// the stack network, logs in through the real API and asserts the flow row
// emitted by the real agent; no route interception or API mock is used.
const fs = require('fs');
const { chromium } = require('playwright');

const base = process.env.APN_BASE_URL || 'http://aegis-frontend:3000';
const secretsFile = process.env.APN_SECRETS_FILE || '/secrets.json';
const hostname = process.env.APN_HOSTNAME || '';
const srcPort = Number(process.env.APN_SRC_PORT || '0');
const dstPort = Number(process.env.APN_DST_PORT || '0');
const dnsQname = process.env.APN_DNS_QNAME || '';
const liveCaptureId = process.env.APN_LIVE_CAPTURE_ID || '';
const ringCaptureId = process.env.APN_RING_CAPTURE_ID || '';
const capturePngPath = process.env.APN_UI_CAPTURE_PNG || '/out/ui-capture.png';
const pagerPngPath = process.env.APN_UI_PAGER_PNG || '/out/ui-pager.png';
const pngPath = process.env.APN_UI_PNG || '/out/ui-flows.png';
const textPath = process.env.APN_UI_TEXT || '/out/ui-flows.txt';
const jsonPath = process.env.APN_UI_JSON || '/out/ui-result.json';
const chromiumPath = process.env.APN_CHROMIUM_PATH || '/usr/bin/chromium';

const result = {
  base_url: base,
  hostname,
  src_port: srcPort,
  dst_port: dstPort,
  checks: {},
  page_errors: [],
  console_errors_after_login: [],
};

(async () => {
  let browser;
  const secrets = JSON.parse(fs.readFileSync(secretsFile, 'utf8'));
  try {
    browser = await chromium.launch({
      headless: true,
      executablePath: chromiumPath,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
    page.on('pageerror', error => result.page_errors.push(String(error)));
    let loggedIn = false;
    page.on('console', message => {
      if (loggedIn && message.type() === 'error') {
        result.console_errors_after_login.push(message.text());
      }
    });

    await page.goto(`${base}/`, { waitUntil: 'domcontentloaded', timeout: 30000 });
    const email = page.getByTestId('login-email');
    await email.waitFor({ state: 'visible', timeout: 30000 });
    await email.fill(secrets.email);
    await page.getByTestId('login-password').fill(secrets.password);
    await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
    await page.locator('#nav-dashboard').waitFor({ state: 'visible', timeout: 30000 });
    loggedIn = true;
    result.checks.login = true;

    await page.locator('#area-fleet').click();
    await page.locator('#nav-firewall').click();
    await page.getByRole('heading', { name: /Firewall Policy/ }).waitFor({ state: 'visible', timeout: 20000 });
    result.checks.firewall_page = true;

    const table = page.getByTestId('policy-flows-table');
    await table.waitFor({ state: 'visible', timeout: 30000 });
    const needle = `127.0.0.1:${srcPort} → 127.0.0.1:${dstPort}`;
    const deadline = Date.now() + 45000;
    let tableText = '';
    while (Date.now() < deadline) {
      tableText = await table.innerText().catch(() => '');
      if (tableText.includes(needle) && tableText.includes(hostname)) break;
      await page.waitForTimeout(500);
    }
    fs.writeFileSync(textPath, tableText, 'utf8');
    result.table_text = tableText;
    result.checks.row_present = tableText.includes(needle) && tableText.includes(hostname);
    result.checks.sensor_conntrack = tableText.includes('sensor: conntrack');
    result.checks.direction_unknown = tableText.includes('direction: unknown');
    result.checks.owner_process_visible = tableText.includes('python');
    result.checks.dns_qname_visible = !dnsQname || tableText.includes(dnsQname);
    result.checks.proto_closed = tableText.includes('tcp · closed');
    result.checks.loopback_badge = /\bloopback\b/i.test(tableText);
    result.checks.unknown_process = /\bunknown\b/i.test(tableText);
    const pageText = await page.locator('body').innerText();
    result.checks.metadata_only_note = pageText.includes('metadata only') && pageText.includes('no payload');
    const pager = page.getByTestId('flows-pager');
    const pagerVisible = await pager.isVisible().catch(() => false);
    const pagerText = pagerVisible ? await pager.innerText().catch(() => '') : '';
    result.checks.pager_visible = pagerVisible;
    result.checks.pagination_note = pageText.includes('per page') && pageText.includes('total');
    result.checks.pager_summary = /Page 1 of \d+/.test(pagerText) && /records total/.test(pagerText);

    if (!result.checks.row_present) {
      throw new Error(`flow row ${needle} for ${hostname} not visible in Firewall table`);
    }
    if (!result.checks.sensor_conntrack || !result.checks.direction_unknown ||
        !result.checks.proto_closed || !result.checks.loopback_badge ||
        !result.checks.metadata_only_note || !result.checks.pager_visible ||
        !result.checks.pagination_note || !result.checks.pager_summary ||
        !result.checks.owner_process_visible || !result.checks.dns_qname_visible) {
      throw new Error('flow row is present but does not show expected conntrack/loopback/closed/pagination fields');
    }
    await table.scrollIntoViewIfNeeded();
    await table.screenshot({ path: pngPath });
    result.checks.screenshot = fs.existsSync(pngPath);
    if (pagerVisible) {
      await pager.scrollIntoViewIfNeeded().catch(() => {});
      await pager.screenshot({ path: pagerPngPath }).catch(() => {});
    }
    result.checks.pager_screenshot = fs.existsSync(pagerPngPath);

    await page.locator('#nav-capture').click();
    await page.getByTestId('capture-page').waitFor({ state: 'visible', timeout: 20000 });
    const captureTable = page.getByTestId('capture-sessions');
    await captureTable.waitFor({ state: 'visible', timeout: 20000 });
    const captureDeadline = Date.now() + 20000;
    let captureText = '';
    while (Date.now() < captureDeadline) {
      captureText = await captureTable.innerText().catch(() => '');
      if (captureText.includes(liveCaptureId) && captureText.includes(ringCaptureId)) break;
      await page.waitForTimeout(500);
    }
    result.capture_table_text = captureText;
    result.checks.capture_page = true;
    result.checks.capture_live_row = captureText.includes(liveCaptureId) && /completed/i.test(captureText);
    result.checks.capture_ring_row = captureText.includes(ringCaptureId) && captureText.includes('ring');
    result.checks.capture_ring_badge = await page.locator('tr[data-source="ring"] [data-testid="capture-ring-badge"]').count() >= 1;
    result.checks.capture_ring_no_stop = await page.locator('tr[data-source="ring"] button[aria-label^="Stop capture session"]').count() === 0;
    result.checks.capture_live_download_button = await page.locator(`button[aria-label="Download capture session ${liveCaptureId}"]`).count() >= 1;
    result.checks.capture_ring_download_button = await page.locator(`button[aria-label="Download capture session ${ringCaptureId}"]`).count() >= 1;
    await captureTable.scrollIntoViewIfNeeded();
    await captureTable.screenshot({ path: capturePngPath });
    result.checks.capture_screenshot = fs.existsSync(capturePngPath);
    if (!result.checks.capture_live_row || !result.checks.capture_ring_row ||
        !result.checks.capture_ring_badge || !result.checks.capture_ring_no_stop ||
        !result.checks.capture_live_download_button || !result.checks.capture_ring_download_button) {
      throw new Error('capture sessions page does not show expected live/ring rows or controls');
    }
    result.checks.no_page_errors = result.page_errors.length === 0;
    result.checks.no_console_errors_after_login = result.console_errors_after_login.length === 0;
    if (!result.checks.no_page_errors) {
      throw new Error(`page errors: ${JSON.stringify(result.page_errors)}`);
    }
    if (!result.checks.no_console_errors_after_login) {
      throw new Error(`console errors after login: ${JSON.stringify(result.console_errors_after_login)}`);
    }
    result.passed = true;
  } catch (error) {
    result.passed = false;
    result.error = String(error && error.stack ? error.stack : error);
  } finally {
    if (browser) await browser.close().catch(() => {});
    fs.writeFileSync(jsonPath, JSON.stringify(result, null, 2), 'utf8');
    console.log(`APN_UI_RESULT ${JSON.stringify({ passed: result.passed, checks: result.checks, error: result.error || null })}`);
    process.exitCode = result.passed ? 0 : 1;
  }
})();
