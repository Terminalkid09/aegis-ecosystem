import { defineConfig, devices } from '@playwright/test';

// E2E pilot (audit F7). Richiede: npm i -D @playwright/test && npx playwright install chromium
// Esecuzione: E2E_EMAIL=... E2E_PASSWORD=... npm run e2e
//
// La sessione si crea una volta sola nel progetto `setup` e viene riusata da
// tutti gli spec (`storageState`): con un login per test il rate limit di
// /auth/login faceva fallire in blocco test diversi, e il fallimento era della
// suite, non del prodotto.
export default defineConfig({
  testDir: './e2e',
  // The Brain limits /auth/me to 300/min per IP and returns Retry-After /
  // X-RateLimit-* headers. The app keeps the limit visible and retries
  // automatically; a test that lands on 429 waits through the window.
  timeout: 120_000,
  retries: 0,
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'http://localhost:5173',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    // The compose smoke test reaches Caddy at https://aegis.local without
    // changing the host's hosts file; both knobs are opt-in.
    ignoreHTTPSErrors: process.env.E2E_IGNORE_HTTPS === '1',
    launchOptions: (() => {
      // Compose smoke uses aegis.local; the ephemeral Keycloak test uses
      // host.docker.internal, which the browser resolves to the Windows host.
      const rules: string[] = [];
      if (process.env.E2E_RESOLVE_AEGIS === '1') rules.push('MAP aegis.local 127.0.0.1');
      if (process.env.E2E_RESOLVE_KEYCLOAK === '1') rules.push('MAP host.docker.internal 127.0.0.1');
      return rules.length ? { args: [`--host-resolver-rules=${rules.join(',')}`] } : undefined;
    })(),
  },
  webServer: process.env.E2E_NO_SERVER
    ? undefined
    : {
        command: 'npm run dev',
        url: 'http://localhost:5173',
        reuseExistingServer: true,
        timeout: 60_000,
      },
  projects: [
    { name: 'setup', testMatch: /global\.setup\.ts/ },
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'], storageState: 'e2e/.auth/state.json' },
      dependencies: ['setup'],
    },
  ],
});
