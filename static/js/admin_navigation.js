const adminMenu = document.querySelector('.admin-menu');

if (adminMenu) {
    const narrow = window.matchMedia('(max-width: 54rem)');
    const syncMenu = () => { adminMenu.open = !narrow.matches; };
    narrow.addEventListener('change', syncMenu);
    syncMenu();
}

const adminLoading = document.querySelector('[data-admin-loading]');
let adminLoadingTimer;
let submittedForm;

document.addEventListener('submit', (event) => {
    if (event.defaultPrevented || !adminLoading) return;
    window.clearTimeout(adminLoadingTimer);
    submittedForm = event.target;
    submittedForm.setAttribute('aria-busy', 'true');
    adminLoadingTimer = window.setTimeout(() => { adminLoading.hidden = false; }, 250);
});

window.addEventListener('pageshow', () => {
    window.clearTimeout(adminLoadingTimer);
    if (adminLoading) adminLoading.hidden = true;
    submittedForm?.removeAttribute('aria-busy');
});

// Copyright (c) Liam Suorsa and Mika Suorsa
