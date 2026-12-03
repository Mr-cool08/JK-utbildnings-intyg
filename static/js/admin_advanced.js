// # Copyright (c) Liam Suorsa and Mika Suorsa
(function () {
  const tableForm = document.getElementById('tableForm');
  const tableSelect = document.getElementById('tableSelect');
  const searchInput = document.getElementById('searchInput');
  const sortSelect = document.getElementById('sortSelect');
  const directionSelect = document.getElementById('directionSelect');
  const tableStatus = document.getElementById('tableStatus');
  const tableContainer = document.getElementById('tableContainer');
  const tableHead = document.getElementById('tableHead');
  const tableBody = document.getElementById('tableBody');
  const pagination = document.getElementById('tablePagination');
  const previous = document.getElementById('previousPage');
  const next = document.getElementById('nextPage');
  const editorForm = document.getElementById('editorForm');
  const editorPanel = document.getElementById('editorPanel');
  const editorTitle = document.getElementById('editorTitle');
  const editorDetails = document.getElementById('editorDetails');
  const editorFields = document.getElementById('editorFields');
  const updateBtn = document.getElementById('updateBtn');
  const editorMessage = document.getElementById('editorMessage');
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;

  let latestLoad;
  let displayed;
  let selected;

  function setMessage(element, message, isError = false) {
    element.textContent = message;
    element.hidden = !message;
    element.classList.toggle('error', isError);
  }

  async function fetchJson(url, options = {}) {
    const endpoint = new URL(url, window.location.origin);
    if (endpoint.origin !== window.location.origin || !endpoint.pathname.startsWith('/admin/advanced/api/')) {
      throw new Error('Ogiltig adress för förfrågan.');
    }
    const response = await fetch(endpoint, options);
    if (!response.headers.get('content-type')?.includes('application/json')) {
      throw new Error('Servern svarade oväntat. Logga in igen och försök på nytt.');
    }
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.message || 'Åtgärden kunde inte genomföras.');
    }
    return data;
  }

  function writeOptions(method, payload) {
    return {
      method,
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken || '' },
      body: JSON.stringify(payload)
    };
  }

  function rowUrl(table) {
    return `/admin/advanced/api/rows/${encodeURIComponent(table)}`;
  }

  function resetEditor() {
    selected = null;
    editorPanel.hidden = true;
    editorFields.replaceChildren();
    editorDetails.replaceChildren();
    setMessage(editorMessage, '');
  }

  function displayValue(column, value) {
    if (column.choices) {
      const labels = new Map(column.choices.map(({ value, label }) => [value, label]));
      return (value || '').split(',').filter(Boolean).map(slug => labels.get(slug) || slug).join(', ') || '–';
    }
    return value == null || value === '' ? '–' : String(value);
  }

  function fieldControl(column, value) {
    let input;
    if (column.choices) {
      input = document.createElement('select');
      input.multiple = true;
      const current = new Set((value || '').split(',').filter(Boolean));
      for (const { value, label, active } of column.choices) {
        const alreadySelected = current.delete(value);
        if (active || alreadySelected) {
          input.add(new Option(active ? label : `${label} (inaktiv)`, value, false, alreadySelected));
        }
      }
      for (const slug of current) {
        input.add(new Option(`${slug} (historisk)`, slug, false, true));
      }
    } else if (column.name === 'note' || column.name === 'invoice_address') {
      input = document.createElement('textarea');
      input.rows = 3;
      input.value = value ?? '';
    } else {
      input = document.createElement('input');
      input.type = column.type === 'Date' ? 'date' : 'text';
      input.value = value ?? '';
      input.required = column.name === 'name' || column.name === 'username';
    }
    if (column.max_length && !column.choices) input.maxLength = column.max_length;
    input.name = column.name;
    return input;
  }

  function selectRow(view, row, focus = false) {
    if (displayed !== view) return;
    resetEditor();
    selected = { view, row };
    editorTitle.textContent = `Post ${row.id} · ${view.label}`;
    for (const column of view.schema) {
      const value = row[column.name];
      if (column.editable) {
        const label = document.createElement('label');
        const input = fieldControl(column, value);
        label.className = 'admin-field';
        label.textContent = column.choices ? 'Kategorier (flera kan väljas)' : column.label;
        label.append(input);
        editorFields.append(label);
      } else {
        const term = document.createElement('dt');
        term.textContent = column.label;
        const description = document.createElement('dd');
        description.textContent = displayValue(column, value);
        const detail = document.createElement('div');
        detail.append(term, description);
        editorDetails.append(detail);
      }
    }
    updateBtn.hidden = !view.schema.some(column => column.editable);
    editorFields.hidden = updateBtn.hidden;
    editorFields.disabled = false;
    updateBtn.disabled = false;
    editorPanel.hidden = false;
    if (focus) editorTitle.focus();
  }

  function render(view, keepRow) {
    sortSelect.replaceChildren(...view.schema.map(column => new Option(column.label, column.name)));
    sortSelect.value = view.sort;

    const headers = document.createElement('tr');
    for (const label of [...view.schema.map(column => column.label), 'Åtgärd']) {
      const th = document.createElement('th');
      th.scope = 'col';
      th.textContent = label;
      headers.append(th);
    }
    tableHead.replaceChildren(headers);
    tableBody.replaceChildren();
    for (const row of view.rows) {
      const tr = document.createElement('tr');
      for (const column of view.schema) {
        const td = document.createElement('td');
        const value = displayValue(column, row[column.name]);
        td.textContent = value.length > 120 ? `${value.slice(0, 120)}…` : value;
        tr.append(td);
      }
      const actionCell = document.createElement('td');
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn btn-secondary';
      button.textContent = 'Öppna';
      button.setAttribute('aria-label', `Öppna post ${row.id}`);
      button.addEventListener('click', () => selectRow(view, row, true));
      actionCell.append(button);
      tr.append(actionCell);
      tableBody.append(tr);
    }
    tableContainer.hidden = view.rows.length === 0;
    previous.disabled = view.page <= 1;
    next.disabled = !view.has_next;
    pagination.hidden = previous.disabled && next.disabled;
    const count = view.rows.length === 1 ? '1 post' : `${view.rows.length} poster`;
    setMessage(tableStatus, view.rows.length ? `Sida ${view.page} · ${count}` : 'Inga poster matchar sökningen.');
    const savedRow = view.rows.find(row => row.id === keepRow);
    if (savedRow) selectRow(view, savedRow);
  }

  async function refresh(query, page = 1, keepRow, successMessage = '') {
    latestLoad?.abort();
    const controller = new AbortController();
    latestLoad = controller;
    displayed = null;
    resetEditor();
    tableContainer.hidden = true;
    pagination.hidden = true;
    previous.disabled = true;
    next.disabled = true;
    setMessage(tableStatus, successMessage ? `${successMessage} Laddar poster…` : 'Laddar poster…');
    const { table, search, sort, direction } = query;
    const params = new URLSearchParams({ page: String(page), sort, direction });
    const options = search ? writeOptions('POST', { search }) : {};
    const endpoint = `${rowUrl(table)}${search ? '/sok' : ''}?${params}`;

    try {
      const [schema, rows] = await Promise.all([
        fetchJson(`/admin/advanced/api/schema/${encodeURIComponent(table)}`, { signal: controller.signal }),
        fetchJson(endpoint, { ...options, signal: controller.signal })
      ]);
      if (latestLoad !== controller || tableSelect.value !== table) return;
      displayed = { ...query, ...rows, schema: schema.schema, label: tableSelect.selectedOptions[0].text };
      render(displayed, keepRow);
      if (successMessage) {
        setMessage(tableStatus, `${successMessage} ${tableStatus.textContent}`);
      }
    } catch (error) {
      if (latestLoad === controller && tableSelect.value === table) {
        setMessage(tableStatus, `${successMessage} ${error.message}`.trim(), true);
      }
    }
  }

  function readQuery(sort = sortSelect.value) {
    return {
      table: tableSelect.value,
      search: searchInput.value.trim(),
      sort,
      direction: directionSelect.value
    };
  }

  function updatedValues(selection) {
    const changes = {};
    for (const column of selection.view.schema.filter(column => column.editable)) {
      const input = editorForm.elements.namedItem(column.name);
      const previousValue = selection.row[column.name];
      if (column.choices) {
        const before = (previousValue || '').split(',').filter(Boolean).sort().join(',');
        const after = Array.from(input.selectedOptions, option => option.value).sort().join(',');
        if (after !== before) changes[column.name] = after;
      } else {
        if (input.value !== (previousValue ?? '')) {
          changes[column.name] = input.value === '' && column.nullable ? null : input.value;
        }
      }
    }
    return changes;
  }

  tableForm.addEventListener('submit', event => {
    event.preventDefault();
    refresh(readQuery());
  });
  tableSelect.addEventListener('change', () => {
    sortSelect.replaceChildren(new Option('Rad-ID', 'id'));
    refresh(readQuery('id'));
  });
  previous.addEventListener('click', () => refresh(displayed, displayed.page - 1));
  next.addEventListener('click', () => refresh(displayed, displayed.page + 1));

  editorForm.addEventListener('submit', async event => {
    event.preventDefault();
    const selection = selected;
    if (!selection || selected.view !== displayed || updateBtn.disabled) return;
    const { view, row } = selection;
    const values = updatedValues(selection);
    if (!Object.keys(values).length) {
      setMessage(editorMessage, 'Det finns inga ändringar att spara.');
      return;
    }
    updateBtn.disabled = true;
    editorFields.disabled = true;
    setMessage(editorMessage, 'Sparar posten…');
    try {
      await fetchJson(`${rowUrl(view.table)}/${row.id}`, writeOptions('PUT', { revision: row.revision, values }));
      if (selected === selection) {
        await refresh(view, view.page, row.id, 'Posten sparades.');
      }
    } catch (error) {
      if (selected === selection) setMessage(editorMessage, error.message, true);
    } finally {
      if (selected === selection) {
        updateBtn.disabled = false;
        editorFields.disabled = false;
      }
    }
  });

  refresh(readQuery());
})();
