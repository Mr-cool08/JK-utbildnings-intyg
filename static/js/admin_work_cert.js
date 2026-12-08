(() => {
    const root = document.querySelector('.work-cert');
    if (!root) return;

    const selection = root.querySelector('[data-cert-selection]');
    if (selection) {
        const selectAll = selection.querySelector('[data-cert-select-all]');
        const entries = Array.from(selection.querySelectorAll('[data-cert-entry]'));
        const count = selection.querySelector('[data-cert-selection-count]');
        const actions = selection.querySelectorAll('[data-cert-selection-action]');

        const synchronizeSelection = () => {
            const selectedCount = entries.filter(entry => entry.checked).length;
            selectAll.checked = selectedCount === entries.length && selectedCount > 0;
            selectAll.indeterminate = selectedCount > 0 && selectedCount < entries.length;
            count.textContent = `${selectedCount} markerade på den här sidan`;
            actions.forEach(action => { action.disabled = selectedCount === 0; });
        };

        selectAll.hidden = false;
        selectAll.addEventListener('change', () => {
            entries.forEach(entry => { entry.checked = selectAll.checked; });
            synchronizeSelection();
        });
        entries.forEach(entry => entry.addEventListener('change', synchronizeSelection));
        window.addEventListener('pageshow', synchronizeSelection);
        synchronizeSelection();
    }

    const upload = root.querySelector('[data-cert-upload]');
    if (upload) {
        const rows = upload.querySelector('[data-cert-upload-rows]');
        const addButton = upload.querySelector('[data-cert-add-row]');
        const rowTemplate = upload.querySelector('[data-cert-upload-template]');
        const uploadStatus = upload.querySelector('[data-cert-upload-status]');
        const rowLimit = Number(upload.dataset.certMaxRows);

        upload.addEventListener('input', ({ target }) => {
            const overrideKind = target.dataset.certValueOverride;
            if (!overrideKind || !target.value) return;
            const row = target.closest('[data-cert-upload-row]');
            row.querySelector(`[data-cert-override="${overrideKind}"]`).checked = true;
        });

        if (addButton && rowTemplate) {
            const synchronizeRows = () => {
                const activeRows = rows.querySelectorAll('[data-cert-upload-row]');
                activeRows.forEach(row => {
                    row.querySelector('[data-cert-remove-row]').hidden = activeRows.length <= 1;
                });
                addButton.disabled = activeRows.length >= rowLimit;
                uploadStatus.textContent = `${activeRows.length} av högst ${rowLimit} filrader`;
            };

            addButton.hidden = false;
            synchronizeRows();

            addButton.addEventListener('click', () => {
                const usedIndices = new Set(Array.from(rows.querySelectorAll('[name="row"]'), input => Number(input.value)));
                const index = Array.from({ length: rowLimit }, (_, index) => index).find(index => !usedIndices.has(index));
                if (index === undefined) return;

                const row = rowTemplate.content.firstElementChild.cloneNode(true);
                row.querySelectorAll('[id], [for], [name], [aria-describedby]').forEach(element => {
                    for (const attr of ['id', 'for', 'name', 'aria-describedby', 'value']) {
                        if (!element.hasAttribute(attr)) continue;
                        element.setAttribute(attr, element.getAttribute(attr).replaceAll('__index__', String(index)));
                    }
                });
                row.querySelector('[data-cert-row-number]').textContent = String(index + 1);
                rows.append(row);
                synchronizeRows();
                row.dispatchEvent(new Event('input', { bubbles: true }));
                row.querySelector('input[type="file"]').focus();
            });

            rows.addEventListener('click', ({ target }) => {
                const removeButton = target.closest('[data-cert-remove-row]');
                if (!removeButton) return;
                removeButton.closest('[data-cert-upload-row]').remove();
                synchronizeRows();
                rows.dispatchEvent(new Event('input', { bubbles: true }));
                addButton.focus();
            });
        }
    }

    root.querySelectorAll('[data-cert-pending]').forEach(form => {
        const message = form.querySelector('[data-cert-pending-status]');
        let submitting = false;
        form.addEventListener('submit', event => {
            if (event.defaultPrevented) return;
            if (submitting) {
                event.preventDefault();
                return;
            }
            submitting = true;
            form.setAttribute('aria-busy', 'true');
            if (message) message.textContent = form.dataset.certPending;
        });
        window.addEventListener('pageshow', () => {
            submitting = false;
            form.removeAttribute('aria-busy');
            if (message) message.textContent = '';
        });
    });

    root.querySelectorAll('[data-cert-watch]').forEach(form => {
        const initialState = snapshot();
        let leaving = false;

        function snapshot() {
            return JSON.stringify(Array.from(new FormData(form), ([name, value]) => (
                [name, typeof value === 'string' ? value : [value.name, value.size]]
            )));
        }

        function warn(event) {
            event.preventDefault();
            event.returnValue = '';
        }

        function synchronizeWarning() {
            if (!leaving && snapshot() !== initialState) {
                window.addEventListener('beforeunload', warn);
            } else {
                window.removeEventListener('beforeunload', warn);
            }
        }

        form.addEventListener('input', synchronizeWarning);
        form.addEventListener('change', synchronizeWarning);
        form.addEventListener('submit', event => {
            if (event.defaultPrevented) return;
            leaving = true;
            synchronizeWarning();
        });
        window.addEventListener('pageshow', () => {
            leaving = false;
            synchronizeWarning();
        });
    });
})();

// # Copyright (c) Liam Suorsa and Mika Suorsa
