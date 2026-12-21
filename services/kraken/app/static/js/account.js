async function changePassword() {
  const current = document.getElementById('current-password');
  const next = document.getElementById('new-password');
  const confirm = document.getElementById('confirm-password');
  const btn = document.getElementById('change-password-btn');
  const msg = document.getElementById('account-msg');

  msg.classList.add('hidden');
  const show = (text, ok) => {
    msg.textContent = text;
    msg.className = 'text-sm rounded-lg px-4 py-3 ' + (ok
      ? 'text-emerald-300 bg-emerald-400/10 border border-emerald-400/20'
      : 'text-rose-400 bg-rose-400/10 border border-rose-400/20');
    msg.classList.remove('hidden');
  };

  if (!current.value || !next.value) { show('Fill in all fields.', false); return; }
  if (next.value.length < 12) { show('New password must be at least 12 characters.', false); return; }
  if (next.value !== confirm.value) { show('New passwords do not match.', false); return; }

  btn.disabled = true;
  try {
    const res = await fetch('api/v1/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password: current.value, new_password: next.value }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { show(data.detail || 'Password change failed.', false); return; }
    if (data.access_token) localStorage.setItem('kraken_token', data.access_token);
    current.value = ''; next.value = ''; confirm.value = '';
    show('Password changed. Other sessions were revoked.', true);
  } catch {
    show('Connection error. Is the server running?', false);
  } finally {
    btn.disabled = false;
  }
}

document.getElementById('change-password-btn').addEventListener('click', changePassword);
