(() => {
  const token = localStorage.getItem('kraken_token');
  const panel = document.getElementById('activation-panel');
  if (!panel) return;

  const statusEl = document.getElementById('activation-status');
  const costEl = document.getElementById('activation-cost');
  const messageEl = document.getElementById('activation-message');
  const toggleBtn = document.getElementById('activation-toggle');
  const labBtn = document.getElementById('activation-lab');
  const dialog = document.getElementById('activation-lab-dialog');
  const dialogCost = document.getElementById('activation-lab-cost');
  const cancelBtn = document.getElementById('activation-lab-cancel');
  const confirmBtn = document.getElementById('activation-lab-confirm');
  let current = null;

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  });

  function costText(cost) {
    if (!cost || !cost.sensors || !cost.lab) return '';
    const s = cost.sensors;
    const l = cost.lab;
    const brokerMemory = Math.max(0, l.memory_mb - s.memory_mb);
    const brokerCpus = Math.max(0, l.cpus - s.cpus).toFixed(2).replace(/0+$/, '').replace(/\.$/, '');
    return (
      `Sensors + RDP: up to ${s.memory_mb} MB RAM / ${s.cpus} CPU. ` +
      `Lab adds the sandbox broker (${brokerMemory} MB / ${brokerCpus} CPU) and each sandbox up to ` +
      `${l.per_sandbox_memory_mb} MB / ${l.per_sandbox_cpus} CPU ` +
      `(max ${l.max_sandboxes} sandboxes). Stopping frees the containers but keeps databases running.`
    );
  }

  function render(data) {
    current = data;
    const available = data.available !== false;
    const labels = {
      off: 'Off — sensors, RDP, broker and lab are stopped.',
      sensors: 'Sensors active — RDP and sensors are running; lab is off.',
      lab: 'Lab active — sensors, RDP and sandbox broker are running.',
    };
    statusEl.textContent = available
      ? (labels[data.mode] || 'Unknown activation state.')
      : 'Activation controller unavailable.';
    costEl.textContent = available
      ? costText(data.resource_cost)
      : (data.error || 'The internal activation controller is not reachable.');
    if (!available) {
      toggleBtn.disabled = true;
      labBtn.disabled = true;
      return;
    }
    toggleBtn.disabled = false;
    labBtn.disabled = false;
    toggleBtn.textContent = data.mode === 'off' ? 'Start sensors' : 'Stop';
    toggleBtn.dataset.mode = data.mode === 'off' ? 'sensors' : 'off';
    labBtn.classList.toggle('hidden', data.mode === 'lab');
  }

  async function refresh() {
    try {
      const res = await fetch('api/v1/activation', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 401) {
        window.location.href = 'login';
        return;
      }
      render(await res.json());
    } catch (err) {
      messageEl.textContent = 'Activation status could not be loaded.';
    }
  }

  async function setMode(mode, successMessage) {
    messageEl.textContent = 'Applying activation change...';
    try {
      const res = await fetch('api/v1/activation', {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify({ mode }),
      });
      const data = await res.json();
      if (!res.ok) {
        messageEl.textContent = data.detail || 'Activation change failed.';
        return;
      }
      render(data);
      messageEl.textContent = successMessage;
    } catch (err) {
      messageEl.textContent = 'Activation change failed.';
    }
  }

  toggleBtn.addEventListener('click', () => {
    const mode = toggleBtn.dataset.mode || 'sensors';
    setMode(mode, mode === 'sensors' ? 'Sensors started.' : 'Optional components stopped.');
  });

  labBtn.addEventListener('click', () => {
    if (!current) return;
    if (dialogCost) dialogCost.textContent = costText(current.resource_cost);
    if (dialog && typeof dialog.showModal === 'function') {
      dialog.showModal();
    } else if (window.confirm(costText(current.resource_cost))) {
      setMode('lab', 'Lab started.');
    }
  });

  cancelBtn?.addEventListener('click', () => dialog?.close());
  confirmBtn?.addEventListener('click', () => {
    dialog?.close();
    setMode('lab', 'Lab started.');
  });

  refresh();
})();
