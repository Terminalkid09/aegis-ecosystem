/* Shared Kraken UI helpers. Loaded from 'self' so the Caddy CSP can keep
   script-src 'self' (no inline scripts or inline event handlers). */
if (window.tailwind) {
  window.tailwind.config = {
    darkMode: 'class',
    theme: { extend: { colors: { brand: 'hsl(var(--k-primary))' } } },
  };
}
const KR_THEME_KEY = 'theme';
function applyStoredTheme() {
  const isDark = localStorage.getItem(KR_THEME_KEY) !== 'light';
  document.documentElement.classList.toggle('dark', isDark);
  document.documentElement.style.colorScheme = isDark ? 'dark' : 'light';
}
applyStoredTheme();

function escapeHtml(str) {
  if (str == null) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function toggleTheme() {
  const isDark = document.documentElement.classList.toggle('dark');
  localStorage.setItem(KR_THEME_KEY, isDark ? 'dark' : 'light');
  document.documentElement.style.colorScheme = isDark ? 'dark' : 'light';
  window.dispatchEvent(new CustomEvent('kraken:theme', { detail: isDark ? 'dark' : 'light' }));
}

function logout() {
  fetch('api/v1/auth/logout', { method: 'POST', credentials: 'include' })
    .finally(() => {
      localStorage.removeItem('kraken_token');
      window.location.href = 'login';
    });
}

let refreshInFlight = null;

async function refreshSession() {
  if (!refreshInFlight) {
    refreshInFlight = fetch('api/v1/auth/refresh', {
      method: 'POST',
      credentials: 'include',
    })
      .then(async (res) => {
        if (!res.ok) throw new Error('session refresh failed');
        const data = await res.json();
        if (!data.access_token) throw new Error('session refresh failed');
        localStorage.setItem('kraken_token', data.access_token);
        return data.access_token;
      })
      .finally(() => { refreshInFlight = null; });
  }
  return refreshInFlight;
}

async function apiFetch(url, options = {}) {
  const opts = { credentials: 'include', ...options };
  const headers = new Headers(options.headers || {});
  if (opts.body && !(opts.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const applyToken = () => {
    const token = localStorage.getItem('kraken_token');
    if (token) headers.set('Authorization', `Bearer ${token}`);
  };
  applyToken();
  opts.headers = headers;
  let res = await fetch(url, opts);
  if (res.status === 401) {
    try {
      await refreshSession();
      applyToken();
      res = await fetch(url, opts);
    } catch {
      localStorage.removeItem('kraken_token');
      window.location.href = 'login';
    }
  }
  return res;
}

function requireAuth() {
  // The HTML route is already gated by the server. API calls use apiFetch(),
  // which rotates an expired access token from the refresh cookie first.
}

function closeMobileNav() {
  document.getElementById('k-sidebar')?.classList.remove('open');
  document.getElementById('k-sidebar-overlay')?.classList.add('hidden');
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('theme-toggle')?.addEventListener('click', toggleTheme);
  document.getElementById('logout-btn')?.addEventListener('click', logout);
  document.getElementById('k-menu-toggle')?.addEventListener('click', () => {
    document.getElementById('k-sidebar')?.classList.toggle('open');
    document.getElementById('k-sidebar-overlay')?.classList.toggle('hidden');
  });
  document.getElementById('k-sidebar-overlay')?.addEventListener('click', closeMobileNav);
  document.querySelectorAll('.k-nav-link').forEach((link) => {
    link.addEventListener('click', closeMobileNav);
  });
});
