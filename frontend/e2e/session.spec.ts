import { test, expect, type Page } from '@playwright/test';
import { openPage } from './nav';

// La sessione sopravvive a un reload. Il bug riportato era esattamente questo:
// "ricarico la pagina e mi richiede l'accesso". Tre cause concorrenti, tutte
// coperte a livello di backend (tests/test_session_lifecycle.py): cookie con
// max_age proprio diverso dal JWT, un duplicato rimasto su un altro path, e
// nessun rinnovo mentre l'utente lavora. Qui si verifica l'effetto finale dal
// punto di vista di chi usa la console.
//
// Credenziali da env (mai nel codice):
//   E2E_EMAIL=admin@aegis.local E2E_PASSWORD=... E2E_BASE_URL=http://localhost:3000 E2E_NO_SERVER=1
//   npx playwright test e2e/session.spec.ts
//
// NOTA: /auth/login ha un rate limit di 5/minuto: questo file fa UN solo login.
const EMAIL = process.env.E2E_EMAIL ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';

async function login(page: Page) {
  await page.goto('/');
  const sidebar = page.locator('#nav-dashboard');
  const emailField = page.getByTestId('login-email');
  // Sessione dal setup (storageState) oppure login: si aspetta quale compare.
  await expect(sidebar.or(emailField).first()).toBeVisible({ timeout: 20000 });
  if (await sidebar.isVisible().catch(() => false)) return;
  await emailField.fill(EMAIL);
  await page.getByTestId('login-password').fill(PASSWORD);
  await page.locator('form').getByRole('button', { name: 'Sign In' }).click();
  await expect(sidebar).toBeVisible({ timeout: 20000 });
}

test.describe('session', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');

  test('a reload keeps the session and does not ask for credentials again', async ({ page }) => {
    const failures: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 400 && !res.url().includes('favicon')) {
        failures.push(`${res.status()} ${new URL(res.url()).pathname}`);
      }
    });

    await login(page);

    await page.reload();
    await expect(page.locator('#nav-dashboard')).toBeVisible({ timeout: 20000 });
    // Il login non deve ricomparire: era il sintomo riferito.
    await expect(page.getByTestId('login-email')).toHaveCount(0);

    // E le pagine devono caricare i dati, non solo la shell: un 401 che svuota
    // l'interfaccia e' indistinguibile da "serve riaccedere".
    // Non usare un host demo: il DB CI e' fresco e puo' non contenere MSI.
    // La testata e l'intestazione della tabella sono rese anche con zero agenti.
    await openPage(page, 'agents');
    await expect(page.getByRole('heading', { name: /Fleet/ })).toBeVisible({ timeout: 20000 });
    await expect(page.locator('main')).toContainText('Hostname', { timeout: 20000 });
    expect(failures, `richieste fallite dopo il reload: ${failures.join('; ')}`).toEqual([]);
  });

});

test.describe('session', () => {
  test.skip(!EMAIL || !PASSWORD, 'E2E_EMAIL/E2E_PASSWORD non impostati');
  // Il logout REVOCA il token. Se usasse la sessione condivisa del setup,
  // tutti i test eseguiti dopo partirebbero con un token blacklistato e
  // fallirebbero per un motivo che non c'entra con quello che verificano.
  // Quindi questo test si crea una sessione propria.
  test.use({ storageState: { cookies: [], origins: [] } });

  test('logging out returns to the login and a reload does not restore it', async ({ page }) => {
    await login(page);
    // Il logout vive nel menu del profilo/sidebar: clicco l'elemento che lo
    // espone senza dipendere dal testo esatto dell'icona.
    const logout = page.getByRole('button', { name: /sign out|logout|esci/i }).first();
    await logout.click();
    await expect(page.getByTestId('login-email')).toBeVisible({ timeout: 15000 });
    await page.reload();
    await expect(page.getByTestId('login-email')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('#nav-dashboard')).toHaveCount(0);
  });
});

test.describe('stale persisted identity', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('persisted user state is not rendered before /auth/me verifies the session', async ({ page }) => {
    await page.addInitScript(() => {
      (window as any).__sawShell = false;
      const check = () => {
        if (document.querySelector('#nav-dashboard')) (window as any).__sawShell = true;
      };
      const start = () => {
        check();
        new MutationObserver(check).observe(document.documentElement, {
          childList: true,
          subtree: true,
        });
      };
      if (document.documentElement) start();
      else document.addEventListener('DOMContentLoaded', start);
    });
    await page.goto('/');
    await page.evaluate(() => {
      localStorage.setItem('aegis-store', JSON.stringify({
        state: {
          user: { id: 1, username: 'stale', email: 'stale@aegis.local', role: 'admin' },
          sessionHint: true,
          settings: { autoRefresh: false, notifications: false, soundAlerts: false },
          shortcuts: {},
          sidebarCollapsed: false,
        },
        version: 0,
      }));
    });
    await page.reload();
    await expect(page.getByTestId('login-email')).toBeVisible({ timeout: 20000 });
    expect(await page.evaluate(() => (window as any).__sawShell)).toBe(false);
    const stored = await page.evaluate(() => JSON.parse(localStorage.getItem('aegis-store') || '{}'));
    expect(stored?.state?.user).toBeUndefined();
    expect(stored?.state?.sessionHint).toBeUndefined();
  });
});
