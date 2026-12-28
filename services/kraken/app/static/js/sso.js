(async () => {
  const statusEl = document.getElementById('sso-status');
  // Hash form: #token=<assertion>[&return=<path>] — the token is read up
  // to the first '&' so a return path can follow it.
  const hashParams = new Map();
  const hash = window.location.hash.startsWith('#')
    ? window.location.hash.slice(1) : '';
  // eslint-disable-next-line no-restricted-syntax
  for (const pair of hash.split('&')) {
    const eq = pair.indexOf('=');
    if (eq > 0) {
      let key;
      let value;
      try {
        key = decodeURIComponent(pair.slice(0, eq));
        value = decodeURIComponent(pair.slice(eq + 1));
      } catch {
        continue;
      }
      hashParams.set(key, value);
    }
  }
  const raw = hashParams.get('token') || '';
  // Return destinations are an allowlist of console pages. Anything else
  // (absolute URLs, schemes, backslashes, unknown paths) falls back to
  // the dashboard, so the parameter cannot turn into an open redirect.
  const ALLOWED_RETURNS = new Set([
    '', './', '/', '/events', '/analysis', '/operations', '/plugins', '/reports', '/account',
  ]);
  const requested = hashParams.get('return');
  const returnTo = requested && ALLOWED_RETURNS.has(requested) ? requested : './';
  // Resolve relative to this page (<base>/sso), never to the host root:
  // in the suite, Kraken is mounted under /kraken/, and a root-relative
  // path would leave Kraken and land in the Aegis console instead.
  const returnHref = returnTo === '' || returnTo === './' || returnTo === '/'
    ? './' : returnTo.slice(1);
  // Keep the assertion out of history/referrer even on failure.
  history.replaceState(null, '', window.location.pathname);
  if (!raw) {
    statusEl.textContent = 'Missing sign-in assertion. Open Kraken from the Aegis console.';
    return;
  }
  try {
    const res = await fetch('api/v1/auth/sso', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: raw }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      statusEl.textContent = data.detail || 'Delegated sign-in failed.';
      return;
    }
    const { access_token } = await res.json();
    if (access_token) localStorage.setItem('kraken_token', access_token);
    window.location.replace(returnHref);
  } catch {
    statusEl.textContent = 'Connection error. Is Kraken running?';
  }
})();
