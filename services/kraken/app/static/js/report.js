// Same-origin print handler for Kraken HTML reports (no inline scripts/CSP).
(() => {
  const button = document.getElementById('print-report');
  if (button) {
    button.addEventListener('click', () => window.print());
  }
})();
