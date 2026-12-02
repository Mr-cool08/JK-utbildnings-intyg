// # Copyright (c) Liam Suorsa and Mika Suorsa
(() => {
  if (window.AdminPanelStorage) return;
  for (const getStorage of [() => window.sessionStorage, () => window.localStorage]) {
    try {
      getStorage().removeItem('admin_last_personnummer');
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
