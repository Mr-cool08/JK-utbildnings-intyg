(() => {
  'use strict';

  const root = document.getElementById('registration');
  if (!root) return;

  // # Spara utkastet enbart på den här sidan. Servern skickar ett aktuellt
  // # CSRF-fält för varje formulär och samtycke bekräftas för vald kontotyp.
  const draft = new Map();
  const inputs = '.apply-form input[type=text], .apply-form input[type=email], .apply-form textarea';
  let pending;
  let currentPath = location.pathname;

  async function navigate(url, fromHistory = false) {
    pending?.abort();
    const request = new AbortController();
    pending = request;
    const switching = root.querySelector('.direct') && !fromHistory;
    root.setAttribute('aria-busy', 'true');
    let next;
    try {
      const response = await fetch(url, {
        signal: request.signal, cache: 'no-store', mode: 'same-origin', redirect: 'error',
      });
      if (!response.ok) throw new Error('Formuläret kunde inte hämtas.');
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      if (request.signal.aborted) return;
      next = page.getElementById('registration');
      if (!next) throw new Error('Registreringssidan saknas.');

      root.querySelectorAll(inputs).forEach(input => draft.set(input.name, input.value));
      next.querySelectorAll(inputs).forEach(input => {
        if (draft.has(input.name)) input.value = draft.get(input.name);
      });
      if (!fromHistory) history.pushState(null, '', url);
      currentPath = location.pathname;
      document.title = page.title;
      document.querySelector('meta[name=description]').content =
        page.querySelector('meta[name=description]').content;
    } catch (error) {
      if (!request.signal.aborted) {
        if (fromHistory) location.reload();
        else location.assign(url);
      }
      return;
    } finally {
      if (pending === request) root.removeAttribute('aria-busy');
    }

    const before = window.registrationMotion?.capture(root);
    root.replaceChildren(...next.childNodes);
    root.dispatchEvent(new Event('registrationchange'));
    const selected = switching && root.querySelector('.switch [aria-current]');
    const target = selected || root.querySelector('h1');
    target.focus({ preventScroll: true });
    if (!selected) window.scrollTo(0, 0);
    else selected.scrollIntoView({ block: 'nearest' });
    window.registrationMotion?.play(root, before);
  }

  root.addEventListener('click', event => {
    if (event.defaultPrevented || event.button !== 0 || event.ctrlKey ||
        event.metaKey || event.shiftKey || event.altKey) return;

    const dialog = root.querySelector('dialog');
    if (event.target.closest('[data-prices]') && dialog?.showModal) {
      event.preventDefault();
      dialog.showModal();
      return;
    }
    if (event.target.closest('[data-close]')) {
      dialog.close();
      return;
    }

    const link = event.target.closest('a[data-account], a[data-back]');
    if (!link || link.origin !== location.origin) return;
    event.preventDefault();
    if (root.querySelector('form[aria-busy=true]')) return;
    if (link.pathname === currentPath && location.pathname === currentPath) {
      pending?.abort();
      return;
    }
    navigate(link.href);
  });

  // # Vanliga formulärskick och omdirigeringar sköts alltid av webbläsaren.
  root.addEventListener('submit', event => {
    if (!event.defaultPrevented) pending?.abort();
  });
  window.addEventListener('popstate', () => {
    pending?.abort();
    if (location.pathname !== currentPath) navigate(location.href, true);
  });
  window.addEventListener('pagehide', () => pending?.abort());

  root.querySelector('.message[role=alert]')?.focus();
  window.registrationMotion?.play(root);
})();

// # Copyright (c) Liam Suorsa and Mika Suorsa
