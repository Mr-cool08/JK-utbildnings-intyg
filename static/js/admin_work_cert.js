(() => {
    const form = document.querySelector('[data-cert-upload]');
    if (!form) return;

    const creating = form.hasAttribute('data-account-create');
    const rows = form.querySelector('[data-cert-upload-rows]');
    const template = form.querySelector('[data-cert-upload-template]');
    const picker = form.querySelector('#cert-files');
    const common = form.querySelector('[data-cert-common]');
    const limitError = form.querySelector('[data-cert-limit-error]');
    const discard = form.querySelector('[data-cert-discard]');
    const pending = form.querySelector('[data-cert-pending-status]');
    const rowLimit = Number(form.dataset.certMaxRows);
    const maxMB = Number(form.dataset.certMaxMb);
    const editableRows = () => Array.from(rows.querySelectorAll('[data-cert-upload-row]'));
    const fileInput = row => row.querySelector('input[type="file"]');

    function showMessage(element, message) {
        element.textContent = message || '';
        element.hidden = !message;
    }

    function updateExpiry(settings) {
        const mode = settings.querySelector('[data-cert-mode]').value;
        for (const kind of ['date', 'duration']) {
            const group = settings.querySelector(`[data-cert-${kind}]`);
            group.hidden = mode !== kind;
            group.querySelectorAll('input').forEach(input => input.disabled = group.hidden);
        }
    }

    function updateNoteHints() {
        for (const row of editableRows()) {
            const ownNote = row.querySelector('[data-cert-note-override]').checked;
            row.querySelector('textarea').placeholder = ownNote ? '' : form.elements.common_note.value;
        }
    }

    form.addEventListener('change', ({target}) => {
        if (target.matches('[data-cert-mode]')) updateExpiry(target.closest('[data-cert-settings]'));
        if (target.matches('[data-cert-note-override]')) {
            if (!target.checked) target.closest('[data-cert-upload-row]').querySelector('textarea').value = '';
            updateNoteHints();
        }
    });
    form.elements.common_note.addEventListener('input', updateNoteHints);
    rows.addEventListener('input', ({target}) => {
        if (target.matches('textarea')) {
            target.closest('[data-cert-upload-row]').querySelector('[data-cert-note-override]').checked = true;
            target.placeholder = '';
        }
    });

    function updateFiles() {
        discard.hidden = true;
        const active = editableRows();
        const files = active.map(row => fileInput(row).files[0]).filter(Boolean);
        const size = files.reduce((total, file) => total + file.size, 0);
        const available = template ? rowLimit : active.length;
        form.querySelector('[data-cert-add-row]').hidden = files.length >= available;
        form.querySelector('[data-cert-upload-status]').textContent = `${files.length} av ${available} filer valda`;
        showMessage(limitError, size > maxMB * 1024 * 1024
            ? `Filerna är för stora. Byt ut eller ta bort filer så att de tillsammans är högst ${maxMB} MB.` : '');
    }
    discard.addEventListener('click', updateFiles);

    function appendRow() {
        const active = editableRows();
        const used = new Set(active.map(row => row.querySelector('[name="row"]').value));
        let index = 0;
        while (used.has(String(index))) index++;
        const row = template.content.firstElementChild.cloneNode(true);
        for (const element of row.querySelectorAll('[name], [id]')) {
            for (const key of ['name', 'id', 'value', 'aria-describedby']) {
                const value = element.getAttribute(key);
                if (value) element.setAttribute(key, value.replaceAll('__index__', String(index)));
            }
        }
        row.querySelector('[data-cert-row-number]').textContent = String(index + 1);
        updateExpiry(row);
        rows.insertBefore(row, active.at(index) ?? null);
        return row;
    }

    function updateFilename(row) {
        const file = fileInput(row).files[0];
        row.querySelector('[data-cert-filename]').textContent = file ? file.name : 'Välj fil på nytt';
        row.querySelector('[data-cert-replace]').textContent = file ? 'Byt fil' : 'Välj fil';
        row.querySelector('[data-cert-remove-row]').hidden = !file;
        showMessage(row.querySelector('[data-cert-row-error]'), '');
    }

    picker.addEventListener('change', () => {
        const files = Array.from(picker.files);
        picker.value = '';
        const active = editableRows();
        const empty = active.filter(row => !fileInput(row).files.length);
        const available = empty.length + (template ? rowLimit - active.length : 0);
        if (files.length > available) {
            showMessage(limitError, `Inga nya filer lades till. Du kan välja högst ${available} till.`);
            discard.hidden = false;
            return;
        }
        if (!active.length) common.open = true;
        for (const file of files) {
            const row = empty.shift() || appendRow();
            const transfer = new DataTransfer();
            transfer.items.add(file);
            fileInput(row).files = transfer.files;
            updateFilename(row);
        }
        updateNoteHints();
        updateFiles();
    });

    rows.addEventListener('change', ({target}) => {
        if (target.type !== 'file') return;
        updateFilename(target.closest('[data-cert-upload-row]'));
        updateFiles();
    });
    rows.addEventListener('click', ({target}) => {
        if (!target.closest('[data-cert-remove-row]')) return;
        const row = target.closest('[data-cert-upload-row]');
        if (template) {
            row.remove();
        } else {
            // Behåll ursprungligt radnummer och uppgifter vid återförsök.
            fileInput(row).value = '';
            updateFilename(row);
        }
        updateFiles();
        picker.focus();
        rows.dispatchEvent(new Event('input', {bubbles: true}));
    });

    function warnBeforeLeaving(event) {
        event.preventDefault();
        event.returnValue = '';
    }

    function snapshot() {
        return JSON.stringify(Array.from(new FormData(form), ([name, value]) => (
            [name, typeof value === 'string' ? value : [value.name, value.size]]
        )));
    }

    function watchChanges() {
        if (snapshot() === initial) window.removeEventListener('beforeunload', warnBeforeLeaving);
        else window.addEventListener('beforeunload', warnBeforeLeaving);
    }

    function setBusy(busy) {
        form.inert = busy;
        form.setAttribute('aria-busy', String(busy));
        form.querySelector('[type="submit"]').disabled = busy;
        pending.textContent = busy ? form.dataset.certPending : '';
    }

    function displayErrors(errors, rowErrors = {}) {
        const fields = new Map(Object.entries(errors));
        const files = new Map(Object.entries(rowErrors));
        showMessage(form.querySelector('[data-account-error]'), errors.__all__);
        for (const field of form.querySelectorAll('[data-account-field]')) {
            const key = field.dataset.accountField;
            const message = fields.get(key);
            showMessage(field, message);
            form.elements.namedItem(key).setAttribute('aria-invalid', String(Boolean(message)));
        }
        for (const row of editableRows()) {
            const index = row.querySelector('[name="row"]').value;
            showMessage(row.querySelector('[data-cert-row-error]'), files.get(index));
        }
        const firstError = form.querySelector('[aria-invalid="true"], [data-cert-row-error]:not([hidden])');
        (firstError || form.querySelector('[data-account-error]')).focus();
    }

    function showAccountResult(ok, data) {
        if (!ok || !data.success) {
            setBusy(false);
            displayErrors(data.errors || {__all__: data.message || 'Kontot kunde inte skapas.'}, data.row_errors);
            return;
        }
        window.removeEventListener('beforeunload', warnBeforeLeaving);
        const result = document.querySelector('[data-account-result]');
        result.querySelector('[role="status"]').textContent = data.success;
        if (data.mail_url) result.querySelector('[data-account-mail]').href = data.mail_url;
        form.reset();
        rows.replaceChildren();
        form.remove();
        result.hidden = false;
        result.focus();
    }

    function createAccount() {
        fetch(form.action, {
            method: 'POST', body: new FormData(form), headers: {Accept: 'application/json'}
        }).then(response => response.json().then(data => showAccountResult(response.ok, data)))
            .catch(() => {
                setBusy(false);
                displayErrors({
                    __all__: 'Svaret kunde inte läsas. Kontrollera under Konton om kontot skapades innan du försöker igen.'
                });
            });
    }

    form.addEventListener('submit', event => {
        if (form.inert || event.defaultPrevented) {
            event.preventDefault();
            return;
        }
        if (discard.hidden && !creating && !editableRows().some(row => fileInput(row).files.length)) {
            showMessage(limitError, 'Välj minst en fil att ladda upp.');
        }
        if (!limitError.hidden) {
            event.preventDefault();
            limitError.focus();
            return;
        }
        setBusy(true);
        if (creating) {
            event.preventDefault();
            createAccount();
        } else {
            window.removeEventListener('beforeunload', warnBeforeLeaving);
        }
    });

    form.querySelectorAll('[data-cert-settings]').forEach(updateExpiry);
    if (!editableRows().length) common.open = false;
    updateNoteHints();
    updateFiles();
    const initial = snapshot();
    form.addEventListener('input', watchChanges);
    form.addEventListener('change', watchChanges);
    window.addEventListener('pageshow', () => {
        if (!form.isConnected) return;
        setBusy(false);
        watchChanges();
    });
})();

// # Copyright (c) Liam Suorsa and Mika Suorsa
