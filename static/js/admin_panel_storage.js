// # Copyright (c) Liam Suorsa and Mika Suorsa
(() => {
  if (window.AdminPanelStorage) return;
  for (const storage of ['sessionStorage', 'localStorage']) {
    try {
      window[storage].removeItem('admin_last_personnummer');
    } catch {
      // Lagring kan vara avstängd i webbläsaren.
    }
  }

  let lastPersonnummer = '';
  window.AdminPanelStorage = {
    storeLastPersonnummer(value) {
      lastPersonnummer = (value || '').trim();
    },
    loadLastPersonnummer() {
      return lastPersonnummer;
    },
  };

  window.addEventListener('pagehide', () => {
    lastPersonnummer = '';
  });
})();
// # Copyright (c) Liam Suorsa and Mika Suorsa
