const adminMenu = document.querySelector('.admin-menu');

if (adminMenu) {
    const narrow = window.matchMedia('(max-width: 54rem)');
    const syncMenu = () => { adminMenu.open = !narrow.matches; };
    narrow.addEventListener('change', syncMenu);
    syncMenu();
}

function showLinkedDetails(hash) {
    const target = document.getElementById(hash.slice(1));
    const details = target?.closest('details');
    if (details) details.open = true;
}

showLinkedDetails(window.location.hash);
window.addEventListener('hashchange', () => showLinkedDetails(window.location.hash));
document.addEventListener('click', (event) => {
    const link = event.target instanceof Element ? event.target.closest('a[href^="#"]') : null;
    if (link) showLinkedDetails(link.hash);
});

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
