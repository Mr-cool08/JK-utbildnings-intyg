(() => {
  'use strict';

  const root = document.getElementById('registration');
  if (!root) return;

  function validOrganizationNumber(value) {
    const digits = value.replace(/[\s-]/g, '');
    if (!/^\d{10}$/.test(digits)) return false;
    const total = [...digits].reduce((sum, digit, index) => {
      const n = Number(digit) * (index % 2 ? 1 : 2);
      return sum + (n > 9 ? n - 9 : n);
    }, 0);
    return total % 10 === 0;
  }

  function issue(control) {
    const value = control.value.trim();
    if (control.type === 'checkbox') {
      return control.checked ? '' : 'Bekräfta att du har läst och förstått villkoren och GDPR-policyn.';
    }
    if (!value && control.required) {
      return `Fyll i ${control.labels[0].textContent.trim().toLowerCase()}.`;
    }
    if (control.name === 'email' &&
        (control.validity.typeMismatch || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value))) {
      return 'Ange en e-postadress, till exempel namn@exempel.se.';
    }
    if (control.name === 'personnummer' &&
        !/^(?:\d{2})?\d{6}-?\d{4}$/.test(value.replace(/\s/g, ''))) {
      return 'Skriv 10 eller 12 siffror, till exempel 900101-0017.';
    }
    if (control.name === 'orgnr' && !validOrganizationNumber(value)) {
      return 'Kontrollera alla 10 siffror i organisationsnumret.';
    }
    return '';
  }

  function validate(control) {
    const message = issue(control);
    const error = document.getElementById(control.id + '-error');
    if (error.textContent !== message) error.textContent = message;
    control.setAttribute('aria-invalid', String(Boolean(message)));
    control.closest('.field')?.classList.toggle('complete', !message && !!control.value.trim());
    return !message;
  }

  function setup() {
    const form = root.querySelector('.apply-form');
    if (!form) return;
    const controls = [...form.querySelectorAll('input:not([type=hidden]), textarea')];
    for (const control of controls) {
      const field = control.closest('.field');
      if (field && control.value.trim() && control.getAttribute('aria-invalid') !== 'true') {
        field.classList.toggle('complete', !issue(control));
      }
      control.addEventListener('blur', () => validate(control));
      control.addEventListener('input', () => {
        field?.classList.remove('complete');
        if (control.getAttribute('aria-invalid') === 'true') validate(control);
      });
    }
    form.noValidate = true;
    form.addEventListener('submit', event => {
      if (form.getAttribute('aria-busy') === 'true') {
        event.preventDefault();
        return;
      }
      const invalid = controls.filter(control => !validate(control));
      if (invalid.length) {
        event.preventDefault();
        invalid[0].focus();
        return;
      }
      const submit = form.querySelector('button[type=submit]');
      const label = submit.querySelector('span');
      submit.dataset.label = label.textContent;
      label.textContent = submit.dataset.pending;
      submit.disabled = true;
      form.setAttribute('aria-busy', 'true');
    });
  }

  setup();
  root.addEventListener('registrationchange', setup);
  window.addEventListener('pageshow', () => {
    const submit = root.querySelector('button[data-label]');
    if (!submit) return;
    submit.disabled = false;
    submit.querySelector('span').textContent = submit.dataset.label;
    submit.form.removeAttribute('aria-busy');
  });
})();

// # Copyright (c) Liam Suorsa and Mika Suorsa
