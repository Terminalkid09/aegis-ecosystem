function showError(message) {
  const errorEl = document.getElementById('error-msg');
  errorEl.textContent = message;
  errorEl.classList.remove('hidden');
}

function clearError() {
  const errorEl = document.getElementById('error-msg');
  errorEl.classList.add('hidden');
  errorEl.textContent = '';
}

function showSetup(tokenAvailable) {
  const setupBox = document.getElementById('setup-box');
  const loginBox = document.getElementById('login-box');
  const hint = document.getElementById('setup-hint');
  setupBox.classList.remove('hidden');
  setupBox.classList.add('flex');
  loginBox.classList.add('hidden');
  if (!tokenAvailable) hint.classList.remove('hidden');
}

async function doLogin() {
  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;
  const btn = document.getElementById('login-btn');

  clearError();
  if (!username || !password) {
    showError('Please enter username and password.');
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Signing in…';

  try {
    const res = await fetch('api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      showError(data.detail || 'Invalid credentials.');
      return;
    }
    const { access_token } = await res.json();
    localStorage.setItem('kraken_token', access_token);
    window.location.href = './';
  } catch {
    showError('Connection error. Is the server running?');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
}

async function doSetup() {
  const token = document.getElementById('setup-token').value.trim();
  const username = document.getElementById('setup-username').value.trim();
  const password = document.getElementById('setup-password').value;
  const btn = document.getElementById('setup-btn');

  clearError();
  if (!token || !username || !password) {
    showError('Please enter token, username and password.');
    return;
  }
  if (password.length < 12) {
    showError('Password must be at least 12 characters.');
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Creating administrator…';
  try {
    const res = await fetch('api/v1/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, username, password }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      showError(data.detail || 'Setup failed.');
      return;
    }
    const { access_token } = await res.json();
    if (access_token) localStorage.setItem('kraken_token', access_token);
    window.location.href = './';
  } catch {
    showError('Connection error. Is the server running?');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create administrator';
  }
}

async function checkSetup() {
  try {
    const res = await fetch('api/v1/auth/setup/status');
    if (!res.ok) return;
    const data = await res.json();
    if (data.setup_required) {
      showSetup(data.token_available === true);
      return;
    }
  } catch {
    // keep the normal login form
  }
  if (localStorage.getItem('kraken_token')) {
    try {
      await refreshSession();
      window.location.href = './';
      return;
    } catch {
      localStorage.removeItem('kraken_token');
    }
  }
}

document.getElementById('login-btn').addEventListener('click', doLogin);
document.getElementById('setup-btn').addEventListener('click', doSetup);
document.addEventListener('keydown', e => {
  if (e.key !== 'Enter') return;
  if (!document.getElementById('setup-box').classList.contains('hidden')) doSetup();
  else doLogin();
});
checkSetup();
