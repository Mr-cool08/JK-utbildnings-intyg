// # Copyright (c) Liam Suorsa and Mika Suorsa
(() => {
  const resetForm = document.getElementById('resetForm');
  const resetAccountType = document.getElementById('resetAccountType');
  const resetPersonnummerRow = document.getElementById('resetPersonnummerRow');
  const resetMessage = document.getElementById('resetMessage');
  const verifyCertificateForm = document.getElementById('verifyCertificateForm');
  const verifyCertificateMessage = document.getElementById('verifyCertificateMessage');
  const deleteAccountForm = document.getElementById('deleteAccountForm');
  const deleteAccountMessage = document.getElementById('deleteAccountMessage');
  const deleteAccountDialog = document.getElementById('deleteAccountDialog');
  const deleteAccountPersonnummerPreview = document.getElementById(
    'deleteAccountPersonnummerPreview',
  );
  const confirmDeleteAccountBtn = document.getElementById('confirmDeleteAccount');
  const cancelDeleteAccountBtn = document.getElementById('cancelDeleteAccount');
  const deleteAccountSelect = document.getElementById('deleteAccountSelect');
  const deleteNotifyEmail = document.getElementById('deleteNotifyEmail');
  const refreshAccountListBtn = document.getElementById('refreshAccountList');
  const updateAccountForm = document.getElementById('updateAccountForm');
  const updateAccountMessage = document.getElementById('updateAccountMessage');
  const legacyEmailHashBody = document.getElementById('legacyEmailHashBody');
  const legacyEmailMessage = document.getElementById('legacyEmailMessage');
  const refreshLegacyEmailHashesBtn = document.getElementById('refreshLegacyEmailHashes');
  const passwordStatusForm = document.getElementById('passwordStatusForm');
  const passwordStatusMessage = document.getElementById('passwordStatusMessage');
  const sendCreateLinkBtn = document.getElementById('sendCreateLinkBtn');
  const fillLastPersonnummerBtn = document.getElementById('fillLastPersonnummerBtn');
  const copyLastPersonnummerBtn = document.getElementById('copyLastPersonnummerBtn');
  const clearAdminFormsBtn = document.getElementById('clearAdminFormsBtn');
  const adminToolsMessage = document.getElementById('adminToolsMessage');
  const csrfToken = document.querySelector('[data-csrf-token]')?.dataset.csrfToken || '';
  const storage = window.AdminPanelStorage;

  function setMessageElement(element, text, isError) {
    if (!element) return;
    element.textContent = text || '';
    element.classList.toggle('error', Boolean(isError));
    element.style.display = text ? '' : 'none';
  }

  async function sendClientLog(payload) {
    if (!payload) return;
    if (payload.url && payload.url.includes('/admin/api/klientlogg')) return;
    try {
      await fetch('/admin/api/klientlogg', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    } catch {
      return;
    }
  }

  async function parseJsonResponse(response, context) {
    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      sendClientLog({
        message: 'Svarade inte med JSON.',
        context,
        url: response.url,
        status: response.status,
        details: { contentType }
      });
      return null;
    }
    try {
      return await response.json();
    } catch {
      sendClientLog({
        message: 'Kunde inte tolka JSON.',
        context,
        url: response.url,
        status: response.status,
        details: { contentType }
      });
      return null;
    }
  }

  function buildUnexpectedFormatError() {
    return new Error('Servern svarade med ett oväntat format. Logga in igen och försök på nytt.');
  }

  function setMessageWithLink(element, text, link, linkText) {
    if (!element) return;
    element.textContent = '';
    element.classList.remove('error');
    if (text) {
      element.appendChild(document.createTextNode(text));
    }
    if (link) {
      const spacer = document.createTextNode(' ');
      element.appendChild(spacer);
      const anchor = document.createElement('a');
      anchor.href = link;
      anchor.textContent = linkText || 'Öppna återställningslänken';
      anchor.target = '_blank';
      anchor.rel = 'noopener';
      element.appendChild(anchor);
    }
    element.style.display = text || link ? '' : 'none';
  }

  function getLastPersonnummer() {
    const stored = storage ? storage.loadLastPersonnummer() : '';
    if (!stored) {
      setMessageElement(
        adminToolsMessage,
        'Sök först upp ett personnummer via PDF-översikten eller något av formulären.',
        true,
      );
      return '';
    }
    return stored;
  }

  function formatDeleteSummary(summary) {
    if (!summary || typeof summary !== 'object') {
      return '';
    }
    const parts = [];
    if (summary.users) {
      parts.push(`${summary.users} konto`);
    }
    if (summary.pending_users) {
      parts.push(`${summary.pending_users} ansökan`);
    }
    if (summary.pdfs) {
      parts.push(`${summary.pdfs} PDF:er`);
    }
    if (summary.supervisor_connections) {
      parts.push(`${summary.supervisor_connections} kopplingar`);
    }
    if (summary.supervisor_link_requests) {
      parts.push(`${summary.supervisor_link_requests} kopplingsförfrågningar`);
    }
    if (summary.password_resets) {
      parts.push(`${summary.password_resets} återställningar`);
    }
    if (summary.company_users) {
      parts.push(`${summary.company_users} företagsanvändare`);
    }
    if (summary.applications) {
      parts.push(`${summary.applications} ansökningar`);
    }
    if (!parts.length) {
      return '';
    }
    return `Raderade: ${parts.join(', ')}.`;
  }

  function buildAccountLabel(account) {
    const status = account.status === 'pending' ? 'Ansökan' : 'Aktivt konto';
    const hash = account.personnummer_hash || '';
    const shortHash = hash ? `${hash.slice(0, 10)}…` : 'okänd hash';
    return `${account.username || 'Okänt konto'} — ${status} (${shortHash})`;
  }

  function shortHash(value) {
    return value ? `${value.slice(0, 10)}…` : 'saknas';
  }

  function formatLegacySources(sources) {
    if (!sources || typeof sources !== 'object') return '';
    return Object.entries(sources)
      .map(([source, count]) => `${source}: ${count}`)
      .join(', ');
  }

  function buildLegacyEmailRow(entry, type) {
    const row = document.createElement('tr');
    const labelCell = document.createElement('td');
    labelCell.textContent = type === 'standardkonto' ? 'Standardkonto' : 'Företagskonto';

    const referenceCell = document.createElement('td');
    const title = entry.username || entry.name || 'Okänd referens';
    const hash = entry.email_hash || '';
    referenceCell.textContent = `${title} (${shortHash(hash)})`;

    const sourcesCell = document.createElement('td');
    sourcesCell.textContent = type === 'standardkonto'
      ? (entry.status === 'pending' ? 'Väntande konto' : 'Aktivt konto')
      : formatLegacySources(entry.sources);

    const emailCell = document.createElement('td');
    const emailInput = document.createElement('input');
    emailInput.type = 'email';
    emailInput.placeholder = 'namn@example.com';
    emailInput.autocomplete = 'email';
    emailInput.dataset.legacyEmailInput = 'true';
    emailCell.appendChild(emailInput);

    const actionCell = document.createElement('td');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-secondary';
    button.textContent = 'Komplettera';
    button.dataset.legacyEmailAction = 'complete';
    button.dataset.referenceType = type;
    button.dataset.emailHash = hash;
    button.dataset.personnummerHash = entry.personnummer_hash || '';
    actionCell.appendChild(button);

    row.append(labelCell, referenceCell, sourcesCell, emailCell, actionCell);
    return row;
  }

  function renderLegacyEmailReferences(data) {
    if (!legacyEmailHashBody) return;
    legacyEmailHashBody.replaceChildren();
    const standardAccounts = Array.isArray(data?.standard_accounts)
      ? data.standard_accounts
      : [];
    const supervisorReferences = Array.isArray(data?.supervisor_references)
      ? data.supervisor_references
      : [];
    const rows = [
      ...standardAccounts.map((entry) => buildLegacyEmailRow(entry, 'standardkonto')),
      ...supervisorReferences.map((entry) => buildLegacyEmailRow(entry, 'foretagskonto')),
    ];
    if (!rows.length) {
      const row = document.createElement('tr');
      const cell = document.createElement('td');
      cell.colSpan = 5;
      cell.textContent = 'Inga hashade e-postreferenser hittades.';
      row.appendChild(cell);
      legacyEmailHashBody.appendChild(row);
      return;
    }
    rows.forEach((row) => legacyEmailHashBody.appendChild(row));
  }

  async function loadLegacyEmailReferences() {
    if (!legacyEmailHashBody) return;
    setMessageElement(legacyEmailMessage, 'Hämtar hashade e-postreferenser…', false);
    try {
      const res = await fetch('/admin/api/epost-hashar/lista');
      const data = await parseJsonResponse(res, 'Hämtade hashade e-postreferenser');
      if (!data) throw buildUnexpectedFormatError();
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte hämta hashade e-postreferenser.');
      }
      renderLegacyEmailReferences(data.data);
      setMessageElement(legacyEmailMessage, 'Hashade e-postreferenser hämtade.', false);
    } catch (err) {
      setMessageElement(legacyEmailMessage, err.message, true);
    }
  }

  async function completeLegacyEmailReference(button) {
    const row = button.closest('tr');
    const input = row ? row.querySelector('[data-legacy-email-input="true"]') : null;
    const email = input ? input.value.trim() : '';
    if (!email) {
      setMessageElement(legacyEmailMessage, 'Ange e-postadressen.', true);
      return;
    }
    setMessageElement(legacyEmailMessage, 'Kompletterar e-postadress…', false);
    try {
      const res = await fetch('/admin/api/epost-hashar/komplettera', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
        },
        body: JSON.stringify({
          reference_type: button.dataset.referenceType || '',
          email_hash: button.dataset.emailHash || '',
          personnummer_hash: button.dataset.personnummerHash || '',
          email,
          ...(csrfToken ? { csrf_token: csrfToken } : {}),
        }),
      });
      const data = await parseJsonResponse(res, 'Kompletterade hashad e-post');
      if (!data) throw buildUnexpectedFormatError();
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte komplettera e-postadressen.');
      }
      setMessageElement(
        legacyEmailMessage,
        data.message || 'E-postadressen har kompletterats.',
        false,
      );
      loadLegacyEmailReferences();
    } catch (err) {
      setMessageElement(legacyEmailMessage, err.message, true);
    }
  }

  async function loadAccountList() {
    if (!deleteAccountSelect) return;
    deleteAccountSelect.replaceChildren();
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = 'Välj konto';
    deleteAccountSelect.appendChild(placeholder);
    try {
      const res = await fetch('/admin/api/konton/lista');
      const data = await parseJsonResponse(res, 'Hämtade kontolista');
      if (!data) {
        throw buildUnexpectedFormatError();
      }
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte hämta kontolistan.');
      }
      const accounts = Array.isArray(data.data) ? data.data : [];
      accounts.forEach((account) => {
        const option = document.createElement('option');
        option.value = account.personnummer_hash || '';
        option.textContent = buildAccountLabel(account);
        option.dataset.username = account.username || '';
        deleteAccountSelect.appendChild(option);
      });
    } catch (err) {
      setMessageElement(deleteAccountMessage, err.message, true);
    }
  }

  async function deleteAccount(personnummerHash, email) {
    setMessageElement(deleteAccountMessage, 'Raderar konto…', false);
    try {
      const trimmedEmail = (email || '').trim();
      const res = await fetch('/admin/api/radera-konto', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {})
        },
        body: JSON.stringify({
          personnummer_hash: personnummerHash,
          ...(trimmedEmail ? { email: trimmedEmail } : {}),
          ...(csrfToken ? { csrf_token: csrfToken } : {})
        }),
      });
      const data = await parseJsonResponse(res, 'Raderade konto');
      if (!data) {
        throw buildUnexpectedFormatError();
      }
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte radera kontot.');
      }
      const summaryText = formatDeleteSummary(data.data);
      setMessageElement(
        deleteAccountMessage,
        summaryText
          ? `${data.message || 'Kontot har raderats.'} ${summaryText}`
          : data.message || 'Kontot har raderats.',
        false,
      );
      if (data.email_warning) {
        setMessageElement(
          deleteAccountMessage,
          `${data.message || 'Kontot har raderats.'} ${data.email_warning}`,
          true,
        );
      }
      if (deleteAccountForm) {
        deleteAccountForm.reset();
        loadAccountList();
      }
    } catch (err) {
      setMessageElement(deleteAccountMessage, err.message, true);
    }
  }

  let pendingDeleteAccount = null;

  if (deleteAccountForm) {
    deleteAccountForm.addEventListener('submit', (event) => {
      event.preventDefault();
      const selectedHash = deleteAccountSelect ? deleteAccountSelect.value.trim() : '';
      if (!selectedHash) {
        setMessageElement(deleteAccountMessage, 'Välj ett konto i listan.', true);
        return;
      }
      const email = deleteNotifyEmail ? deleteNotifyEmail.value.trim() : '';
      const selectedOption = deleteAccountSelect?.selectedOptions?.[0];
      const labelText = selectedOption ? selectedOption.textContent : selectedHash;
      pendingDeleteAccount = {
        personnummerHash: selectedHash,
        email,
        label: labelText || selectedHash,
      };
      if (deleteAccountPersonnummerPreview) {
        deleteAccountPersonnummerPreview.textContent = pendingDeleteAccount.label;
      }
      if (deleteAccountDialog && typeof deleteAccountDialog.showModal === 'function') {
        deleteAccountDialog.showModal();
        return;
      }
      if (
        window.confirm(
          'Är du säker på att du vill radera kontot? Alla kopplade data tas bort.',
        )
      ) {
        deleteAccount(selectedHash, email);
      } else {
        pendingDeleteAccount = null;
        if (deleteAccountPersonnummerPreview) {
          deleteAccountPersonnummerPreview.textContent = '';
        }
      }
    });
  }

  if (confirmDeleteAccountBtn) {
    confirmDeleteAccountBtn.addEventListener('click', () => {
      const pending = pendingDeleteAccount;
      if (deleteAccountDialog && deleteAccountDialog.open) {
        deleteAccountDialog.close();
      }
      if (pending) {
        deleteAccount(pending.personnummerHash, pending.email);
      }
    });
  }

  if (cancelDeleteAccountBtn) {
    cancelDeleteAccountBtn.addEventListener('click', () => {
      if (deleteAccountDialog && deleteAccountDialog.open) {
        deleteAccountDialog.close();
      }
      pendingDeleteAccount = null;
    });
  }

  if (deleteAccountDialog) {
    deleteAccountDialog.addEventListener('close', () => {
      pendingDeleteAccount = null;
    });
  }


  if (passwordStatusForm) {
    const passwordStatusPersonnummerInput = document.getElementById('passwordStatusPersonnummer');
    const passwordStatusEmailInput = document.getElementById('passwordStatusEmail');

    const getPasswordStatusPayload = () => ({
      personnummer: passwordStatusPersonnummerInput ? passwordStatusPersonnummerInput.value.trim() : '',
      email: passwordStatusEmailInput ? passwordStatusEmailInput.value.trim() : '',
    });

    passwordStatusForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!passwordStatusMessage) return;
      const payload = getPasswordStatusPayload();
      if (!payload.personnummer) {
        setMessageElement(passwordStatusMessage, 'Ange personnummer.', true);
        return;
      }
      if (storage) {
        storage.storeLastPersonnummer(payload.personnummer);
      }
      setMessageElement(passwordStatusMessage, 'Kontrollerar lösenordsstatus…', false);
      try {
        const res = await fetch('/admin/api/konton/losenord-status', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
          },
          body: JSON.stringify({
            ...payload,
            ...(csrfToken ? { csrf_token: csrfToken } : {}),
          }),
        });
        const data = await parseJsonResponse(res, 'Kontrollerade lösenordsstatus');
        if (!data) {
          throw buildUnexpectedFormatError();
        }
        if (!res.ok) {
          throw new Error(data.message || 'Kunde inte kontrollera lösenordsstatus.');
        }
        setMessageElement(passwordStatusMessage, data.message || 'Lösenordsstatus hämtad.', false);
      } catch (err) {
        setMessageElement(passwordStatusMessage, err.message, true);
      }
    });

    if (sendCreateLinkBtn) {
      sendCreateLinkBtn.addEventListener('click', async () => {
        if (!passwordStatusMessage) return;
        const payload = getPasswordStatusPayload();
        if (!payload.personnummer) {
          setMessageElement(passwordStatusMessage, 'Ange personnummer.', true);
          return;
        }
        setMessageElement(passwordStatusMessage, 'Skickar skapa-konto-länk…', false);
        try {
          const res = await fetch('/admin/api/konton/skapa-losenordslank', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
            },
            body: JSON.stringify({
              ...payload,
              ...(csrfToken ? { csrf_token: csrfToken } : {}),
            }),
          });
          const data = await parseJsonResponse(res, 'Skickade skapa-konto-länk');
          if (!data) {
            throw buildUnexpectedFormatError();
          }
          if (!res.ok) {
            throw new Error(data.message || 'Kunde inte skicka skapa-konto-länk.');
          }
          setMessageWithLink(
            passwordStatusMessage,
            data.message || 'Skapa-konto-länk skickad.',
            data.link,
            'Öppna skapa-konto-länken',
          );
        } catch (err) {
          setMessageElement(passwordStatusMessage, err.message, true);
        }
      });
    }
  }

  if (resetForm) {
    const resetPersonnummerInput = document.getElementById('resetPersonnummer');
    const resetEmailInput = document.getElementById('resetEmail');

    const updateResetFields = () => {
      if (!resetAccountType || !resetPersonnummerRow || !resetPersonnummerInput || !resetEmailInput) {
        return;
      }
      const type = resetAccountType.value;
      const isForetagskonto = type === 'foretagskonto';
      resetPersonnummerRow.hidden = isForetagskonto;
      resetPersonnummerInput.required = !isForetagskonto;
      resetEmailInput.placeholder = isForetagskonto ? 'foretagskonto@example.com' : 'user@example.com';
    };

    if (resetAccountType) {
      resetAccountType.addEventListener('change', updateResetFields);
    }
    updateResetFields();

    resetForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!resetMessage) return;
      setMessageElement(resetMessage, 'Skickar återställningslänk…', false);
      const personnummer = resetPersonnummerInput ? resetPersonnummerInput.value.trim() : '';
      const email = resetEmailInput ? resetEmailInput.value.trim() : '';
      const accountType = resetAccountType ? resetAccountType.value : 'standard';
      if (storage && personnummer) {
        storage.storeLastPersonnummer(personnummer);
      }
      try {
        const res = await fetch('/admin/api/skicka-aterstallning', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ personnummer, email, account_type: accountType })
        });
        const data = await parseJsonResponse(res, 'Skickade återställning');
        if (!data) {
          throw buildUnexpectedFormatError();
        }
        if (!res.ok) {
          throw new Error(data.message || 'Kunde inte skicka återställning.');
        }
        setMessageWithLink(resetMessage, data.message || 'Återställningsmejl skickat.', data.link);
      } catch (err) {
        setMessageElement(resetMessage, err.message, true);
      }
    });
  }

  if (verifyCertificateForm) {
    setMessageElement(verifyCertificateMessage, '', false);
    verifyCertificateForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!verifyCertificateMessage) return;
      const personnummerInput = document.getElementById('verifyPersonnummer');
      const personnummer = personnummerInput ? personnummerInput.value.trim() : '';
      if (!personnummer) {
        setMessageElement(verifyCertificateMessage, 'Ange personnummer.', true);
        return;
      }
      if (storage) {
        storage.storeLastPersonnummer(personnummer);
      }
      setMessageElement(verifyCertificateMessage, 'Verifierar…', false);
      try {
        const res = await fetch('/admin/api/intyg/verifiera', {
          method: 'POST',
          body: new URLSearchParams({
            personnummer,
            csrf_token: csrfToken,
          }),
        });
        const data = await parseJsonResponse(res, 'Verifierade certifikat');
        if (!data) {
          throw buildUnexpectedFormatError();
        }
        if (!res.ok) {
          throw new Error(data.message || 'Kunde inte verifiera certifikat.');
        }
        if (data.verified) {
          setMessageElement(verifyCertificateMessage, 'Standardkontots certifikat är verifierat.', false);
        } else {
          setMessageElement(verifyCertificateMessage, 'Standardkontots certifikat är inte verifierat.', true);
        }
      } catch (err) {
        setMessageElement(verifyCertificateMessage, err.message, true);
      }
    });
  }

  if (updateAccountForm) {
    updateAccountForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!updateAccountMessage) return;
      const formData = new FormData(updateAccountForm);
      const personnummer = formData.get('personnummer')?.toString().trim() || '';
      const username = formData.get('username')?.toString().trim() || '';
      const email = formData.get('email')?.toString().trim() || '';
      if (!personnummer || !username || !email) {
        setMessageElement(updateAccountMessage, 'Fyll i alla fält.', true);
        return;
      }
      if (storage) {
        storage.storeLastPersonnummer(personnummer);
      }
      setMessageElement(updateAccountMessage, 'Uppdaterar konto…', false);
      try {
        const res = await fetch('/admin/api/konton/uppdatera', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
          },
          body: JSON.stringify({
            personnummer,
            username,
            email,
            ...(csrfToken ? { csrf_token: csrfToken } : {}),
          }),
        });
        const data = await parseJsonResponse(res, 'Uppdaterade konto');
        if (!data) {
          throw buildUnexpectedFormatError();
        }
        if (!res.ok) {
          throw new Error(data.message || 'Kunde inte uppdatera kontot.');
        }
        setMessageElement(updateAccountMessage, data.message || 'Kontot har uppdaterats.', false);
        updateAccountForm.reset();
        loadAccountList();
      } catch (err) {
        setMessageElement(updateAccountMessage, err.message, true);
      }
    });
  }

  if (refreshAccountListBtn) {
    refreshAccountListBtn.addEventListener('click', () => {
      loadAccountList();
    });
  }

  if (refreshLegacyEmailHashesBtn) {
    refreshLegacyEmailHashesBtn.addEventListener('click', () => {
      loadLegacyEmailReferences();
    });
  }

  if (legacyEmailHashBody) {
    legacyEmailHashBody.addEventListener('click', (event) => {
      const button = event.target.closest('[data-legacy-email-action="complete"]');
      if (!button) return;
      completeLegacyEmailReference(button);
    });
  }

  if (fillLastPersonnummerBtn) {
    fillLastPersonnummerBtn.addEventListener('click', () => {
      const personnummer = getLastPersonnummer();
      if (!personnummer) return;
      const targets = document.querySelectorAll('[data-personnummer-target="true"]');
      targets.forEach((input) => {
        input.value = personnummer;
      });
      setMessageElement(adminToolsMessage, 'Personnummer ifyllda.', false);
    });
  }

  if (copyLastPersonnummerBtn) {
    copyLastPersonnummerBtn.addEventListener('click', async () => {
      const personnummer = getLastPersonnummer();
      if (!personnummer) return;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(personnummer);
        } else {
          const tempInput = document.createElement('input');
          tempInput.value = personnummer;
          document.body.appendChild(tempInput);
          tempInput.select();
          document.execCommand('copy');
          document.body.removeChild(tempInput);
        }
        setMessageElement(adminToolsMessage, 'Personnummer kopierat.', false);
      } catch (err) {
        setMessageElement(adminToolsMessage, 'Kunde inte kopiera personnummer.', true);
      }
    });
  }

  if (clearAdminFormsBtn) {
    clearAdminFormsBtn.addEventListener('click', () => {
      document.querySelectorAll('form').forEach((form) => form.reset());
      [
        resetMessage,
        verifyCertificateMessage,
        deleteAccountMessage,
        updateAccountMessage,
        legacyEmailMessage,
        passwordStatusMessage,
      ].forEach((element) => {
        if (element) {
          setMessageElement(element, '', false);
        }
      });
      setMessageElement(adminToolsMessage, 'Formulär rensade.', false);
    });
  }

  loadAccountList();
  loadLegacyEmailReferences();
})();
// # Copyright (c) Liam Suorsa and Mika Suorsa
