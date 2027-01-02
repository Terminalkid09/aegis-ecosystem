import { test, expect, type Page } from '@playwright/test';
import { openPage, waitForAuthRecovery } from './nav';

// Ogni pagina deve RENDERIZZARE, non solo rispondere: il bug di YARA & FIM era
// un crash in render (`undefined.filter`) che finiva nell'error boundary, e da
// fuori sembrava "la pagina non carica". Qui si clicca ogni voce della sidebar
// e si verifica che nessuna pagina mostri il fallback.
//
// Credenziali da env (mai nel codice):
//   E2E_EMAIL=admin@aegis.local E2E_PASSWORD=... E2E_BASE_URL=http://localhost:3000 E2E_NO_SERVER=1
//   npx playwright test e2e/pages.spec.ts
//
// NOTA: /auth/login ha un rate limit di 5/minuto, quindi questo file fa UN
// login per test (3 in totale) e non uno per pagina.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

const PAGES: { id: string; label: string }[] = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'alerts', label: 'Alerts' },
  { id: 'agents', label: 'Endpoints' },
  { id: 'discovery', label: 'Discovery' },
  { id: 'deploy', label: 'Deploy' },
  { id: 'sentinel', label: 'SentinelX' },
  { id: 'ai', label: 'AI' },
  { id: 'playbooks', label: 'Playbooks' },
  { id: 'rules', label: 'Rules' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'audit', label: 'Audit' },
  { id: 'syslog', label: 'Syslog' },
  { id: 'logsources', label: 'Log Sources' },
  { id: 'search', label: 'Search' },
  { id: 'timeline', label: 'Timeline' },
  { id: 'timemachine', label: 'Time Machine' },
  { id: 'coverage', label: 'ATT&CK Coverage' },
  { id: 'suppressions', label: 'Suppressions' },
  { id: 'honeytoken', label: 'Honeytokens' },
  { id: 'ocsf', label: 'OCSF Export' },
  { id: 'firewall', label: 'Firewall' },
  { id: 'dns', label: 'DNS' },
  { id: 'capture', label: 'Packet Capture' },
  { id: 'kraken', label: 'Kraken' },
  { id: 'workbench', label: 'SOC Workbench' },
  { id: 'yara', label: 'YARA & FIM' },
  { id: 'settings', label: 'Settings' },
  { id: 'users', label: 'Users & Roles' },
];

const ERROR_BOUNDARY = 'This view hit an error';

async function login(page: Page) {
  await page.goto('/');
  const sidebar = page.locator('#nav-dashboard');
  const emailField = page.getByTestId('login-email');
  // La sessione arriva dallo storageState del setup: se e' valida la sidebar
  // compare e il form non esiste. Si attende quale delle due si presenta,
  // invece di riautenticarsi sempre (un login per test esauriva il rate limit).
  // Un 429 reale sul probe /auth/me viene mostrato dall'app e ritentato da
  // solo: qui si aspetta la guarigione, senza nascondere il limite.
  await waitForAuthRecovery(page);
  if (await sidebar.isVisible().catch(() => false)) return;
  await emailField.fill(EMAIL);
  await page.getByTestId('login-password').fill(PASSWORD);
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  await expect(sidebar).toBeVisible({ timeout: 20000 });
}

test.describe('page rendering', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('every page renders without the error boundary', async ({ page }) => {
    // Traccia l'URL, non solo il messaggio: un 401 senza rotta non si debugga.
    const failures: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 400 && !res.url().includes('favicon')) {
        failures.push(`${res.status()} ${new URL(res.url()).pathname}`);
      }
    });

    await login(page);
    const broken: string[] = [];
    for (const { id, label } of PAGES) {
      await openPage(page, id);
      // Il boundary è keyed su currentPage: cambiare pagina lo azzera, quindi
      // ogni iterazione parte pulita.
      //
      // Attesa DETERMINISTICA, non un waitForTimeout fisso: le pagine sono chunk
      // lazy e con più worker in parallelo 1,2s misurava la velocità del disco,
      // non il render (falliva a rotazione su pagine diverse, sempre passando se
      // eseguita da sola). Qui si attende che <main> abbia contenuto, con un
      // tetto: se non arriva, la pagina è davvero vuota e viene segnalata.
      try {
        await expect
          .poll(async () => (await page.locator('main').innerText()).trim().length, { timeout: 15000 })
          .toBeGreaterThan(40);
      } catch {
        // propaga sotto come pagina non renderizzata, con la lunghezza misurata
      }
      const crashed = await page.getByText(ERROR_BOUNDARY).count();
      const text = (await page.locator('main').innerText()).trim();
      if (crashed > 0 || text.length <= 40) {
        broken.push(`${label} (boundary=${crashed > 0}, lunghezza=${text.length})`);
      }
    }
    expect(failures, `richieste fallite: ${failures.join('; ')}`).toEqual([]);
    expect(broken, `pagine senza render: ${broken.join('; ')}`).toEqual([]);
  });

  test('YARA & FIM loads rules and the endpoint watchlist', async ({ page }) => {
    await login(page);
    await openPage(page, 'yara');

    await expect(page.getByRole('heading', { name: /File Integrity Monitoring/ })).toBeVisible({ timeout: 15000 });
    // Il contatore delle regole viene dal backend: se è renderizzato, la query
    // è andata a buon fine (0 regole è un valore valido, come lo spinner no).
    await expect(page.getByRole('heading', { name: /Rules \(\d+\)/ })).toBeVisible({ timeout: 15000 });
    // Il selettore endpoint è presente e pronto (non disabilitato): è il punto
    // che crashava quando la lista agenti non era ancora arrivata.
    const selector = page.locator('select').first();
    await expect(selector).toBeVisible();
    await expect(selector).toBeEnabled({ timeout: 15000 });
    await expect(page.getByText(ERROR_BOUNDARY)).toHaveCount(0);
  });

  test('Settings shows the AI provider section with English labels', async ({ page }) => {
    await login(page);
    await openPage(page, 'settings');
    await expect(page.getByRole('heading', { name: /Platform Settings/ })).toBeVisible({ timeout: 15000 });
    // Le sezioni si aprono in place nel pannello a destra (nessuno scroll).
    await page.getByTestId('settings-nav').getByRole('tab', { name: 'AI Provider' }).click();
    await expect(page.getByRole('heading', { name: 'AI Provider' })).toBeVisible({ timeout: 15000 });

    // Il select del provider è quello dentro la card con l'heading "AI Provider".
    const aiCard = page.locator('div.card', { has: page.getByRole('heading', { name: 'AI Provider' }) }).first();
    // Il select compare quando /ai/settings risponde: senza questo wait si
    // legge la card in stato di caricamento e le opzioni sono vuote.
    await expect(aiCard.locator('select')).toBeVisible({ timeout: 20000 });
    const labels = (await aiCard.locator('select option').allInnerTexts()).join(' | ');
    expect(labels).toMatch(/Auto \(use whatever responds\)/);
    expect(labels).toMatch(/Disabled/);
    expect(labels).toMatch(/Ollama/);
    // Nessuna etichetta italiana: la UI è tutta in inglese.
    expect(labels).not.toMatch(/Disattivata|ciò che risponde|locale o server/);
  });
});
