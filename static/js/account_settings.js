'use strict';

const period = document.getElementById('period');
const months = document.getElementById('months');
const customPeriod = document.getElementById('custom-period');

function updateReminderPeriod() {
    const custom = period.value === 'custom';
    customPeriod.hidden = !custom;
    months.disabled = !custom;
    months.required = custom;
}

period.addEventListener('change', updateReminderPeriod);
updateReminderPeriod();

const settingsError = document.querySelector('.settings-error');
if (settingsError) {
    settingsError.focus({ preventScroll: true });
    settingsError.scrollIntoView({ block: 'center' });
}

// # Copyright (c) Liam Suorsa and Mika Suorsa
