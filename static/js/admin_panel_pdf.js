// # Copyright (c) Liam Suorsa and Mika Suorsa
(() => {
  const pdfLookupForm = document.getElementById('pdfLookupForm');
  const pdfLookupMessage = document.getElementById('pdfLookupMessage');
  const pdfResults = document.getElementById('pdfResults');
  const pdfResultBody = document.getElementById('pdfResultBody');
  const storage = window.AdminPanelStorage;
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';
  const jsonHeaders = { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken };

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
        headers: jsonHeaders,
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

  function normalizeCategories(list) {
    if (!Array.isArray(list)) return [];
    const normalized = [];
    const seen = new Set();
    list.forEach((entry) => {
      let slug;
      let label;
      if (Array.isArray(entry) && entry.length >= 2) {
        [slug, label] = entry;
      } else if (entry && typeof entry === 'object') {
        ({ slug, label } = entry);
      }
      if (typeof slug === 'string' && typeof label === 'string') {
        const trimmedSlug = slug.trim();
        const trimmedLabel = label.trim();
        if (trimmedSlug && trimmedLabel && !seen.has(trimmedSlug)) {
          normalized.push({ slug: trimmedSlug, label: trimmedLabel });
          seen.add(trimmedSlug);
        }
      }
    });
    return normalized;
  }

  const categoryConfig = document.querySelector('[data-course-categories]')?.dataset.courseCategories;
  let categories = normalizeCategories(JSON.parse(categoryConfig || '[]'));
  let latestLookup = 0;

  function setLookupMessage(text, isError) {
    setMessageElement(pdfLookupMessage, text, isError);
  }

  function renderCategoryOptions(selected) {
    const normalizedSelected = new Set(selected || []);

    if (!categories.length) {
      const span = document.createElement('span');
      span.className = 'category-empty';
      span.textContent = 'Inga kategorier tillgängliga.';
      return { control: span, disabled: true };
    }

    const select = document.createElement('select');
    select.multiple = true;
    select.className = 'category-select';
    select.size = Math.min(6, Math.max(3, categories.length));

    categories.forEach(({ slug, label }) => {
      const option = document.createElement('option');
      option.value = slug;
      option.textContent = label;
      option.selected = normalizedSelected.has(slug);
      select.appendChild(option);
    });

    return { control: select, disabled: false };
  }

  function renderPdfRow(pdf, personnummer, lookup) {
    const tr = document.createElement('tr');
    const idCell = document.createElement('td');
    idCell.textContent = String(pdf.id);
    tr.appendChild(idCell);

    const fileCell = document.createElement('td');
    fileCell.textContent = pdf.filename;
    tr.appendChild(fileCell);

    const categoryCell = document.createElement('td');
    const { control, disabled } = renderCategoryOptions(pdf.categories);
    categoryCell.appendChild(control);
    tr.appendChild(categoryCell);

    const uploadedCell = document.createElement('td');
    uploadedCell.textContent = pdf.uploaded_at ? new Date(pdf.uploaded_at).toLocaleString('sv-SE') : '';
    tr.appendChild(uploadedCell);

    const actionsCell = document.createElement('td');
    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.textContent = 'Spara kategorier';
    saveBtn.disabled = disabled;
    saveBtn.title = disabled ? 'Inga kategorier har konfigurerats.' : '';
    saveBtn.addEventListener('click', async () => {
      if (disabled) return;
      const selectedValues = Array.from(control.selectedOptions).map((o) => o.value);
      await updatePdf(pdf.id, selectedValues, personnummer, lookup);
    });
    const deleteBtn = document.createElement('button');
    deleteBtn.type = 'button';
    deleteBtn.className = 'danger';
    deleteBtn.textContent = 'Ta bort PDF';
    deleteBtn.addEventListener('click', async () => {
      if (!window.confirm('Är du säker på att du vill ta bort PDF:en?')) {
        return;
      }
      await deletePdf(pdf.id, personnummer, lookup);
    });

    actionsCell.appendChild(saveBtn);
    actionsCell.appendChild(deleteBtn);
    tr.appendChild(actionsCell);
    return tr;
  }

  async function fetchOverview(personnummer, message = '') {
    const lookup = ++latestLookup;
    pdfResults.hidden = true;
    pdfResultBody.replaceChildren();
    setLookupMessage(message || 'Hämtar uppgifter…', false);
    try {
      const res = await fetch('/admin/api/oversikt', {
        method: 'POST',
        headers: jsonHeaders,
        body: JSON.stringify({ personnummer })
      });
      const data = await parseJsonResponse(res, 'Hämtade PDF-översikt');
      if (lookup !== latestLookup) return;
      if (!data) {
        throw buildUnexpectedFormatError();
      }
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte hämta uppgifter.');
      }
      if (!data.data || !Array.isArray(data.data.pdfs) || data.data.pdfs.length === 0) {
        setLookupMessage(message || 'Inga PDF:er hittades för angivet personnummer.', false);
        return;
      }
      categories = normalizeCategories(data.data.categories);
      data.data.pdfs.forEach((pdf) => {
        pdfResultBody.appendChild(renderPdfRow(pdf, personnummer, lookup));
      });
      pdfResults.hidden = false;
      setLookupMessage(message || 'PDF:er hämtade.', false);
    } catch (err) {
      if (lookup !== latestLookup) return;
      pdfResults.hidden = true;
      setLookupMessage(err.message, true);
    }
  }

  async function updatePdf(pdfId, newCategories, personnummer, lookup) {
    setLookupMessage('Sparar kategorier…', false);
    try {
      const res = await fetch('/admin/api/uppdatera-pdf', {
        method: 'POST',
        headers: jsonHeaders,
        body: JSON.stringify({ personnummer, pdf_id: pdfId, categories: newCategories })
      });
      const data = await parseJsonResponse(res, 'Uppdaterade PDF-kategorier');
      if (!data) {
        throw buildUnexpectedFormatError();
      }
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte uppdatera PDF.');
      }
      if (lookup === latestLookup) await fetchOverview(personnummer, 'Kategorier uppdaterade.');
    } catch (err) {
      if (lookup === latestLookup) setLookupMessage(err.message, true);
    }
  }

  async function deletePdf(pdfId, personnummer, lookup) {
    setLookupMessage('Tar bort PDF…', false);
    try {
      const res = await fetch('/admin/api/radera-pdf', {
        method: 'POST',
        headers: jsonHeaders,
        body: JSON.stringify({ personnummer, pdf_id: pdfId, bekrafta: true })
      });
      const data = await parseJsonResponse(res, 'Raderade PDF');
      if (!data) {
        throw buildUnexpectedFormatError();
      }
      if (!res.ok) {
        throw new Error(data.message || 'Kunde inte ta bort PDF.');
      }
      if (lookup === latestLookup) await fetchOverview(personnummer, 'PDF borttagen.');
    } catch (err) {
      if (lookup === latestLookup) setLookupMessage(err.message, true);
    }
  }

  if (pdfLookupForm) {
    pdfLookupForm.addEventListener('submit', (event) => {
      event.preventDefault();
      const input = document.getElementById('lookupPersonnummer');
      if (!input) return;
      const value = input.value.trim();
      if (!value) {
        setLookupMessage('Ange ett personnummer.', true);
        return;
      }
      if (storage) {
        storage.storeLastPersonnummer(value);
      }
      fetchOverview(value);
    });
    window.addEventListener('pagehide', () => {
      latestLookup += 1;
      pdfResults.hidden = true;
      pdfResultBody.replaceChildren();
    });
  }
})();
// # Copyright (c) Liam Suorsa and Mika Suorsa
