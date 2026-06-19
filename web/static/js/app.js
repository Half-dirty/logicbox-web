document.addEventListener('click', function (event) {
  const confirmTarget = event.target.closest('[data-confirm]');
  if (confirmTarget && !confirm(confirmTarget.dataset.confirm)) {
    event.preventDefault();
    return;
  }

  const interactive = event.target.closest('a, button, input, select, textarea, label, form');
  if (interactive) return;

  const row = event.target.closest('tr[data-href]');
  if (row && row.dataset.href) {
    window.location.href = row.dataset.href;
  }
});

function updateObjectParentOptions() {
  const form = document.querySelector('[data-object-form]');
  if (!form) return;
  const typeSelect = form.querySelector('[data-object-type]');
  const parentSelect = form.querySelector('[data-object-parent]');
  const parentRow = form.querySelector('[data-parent-row]');
  const parentHelp = form.querySelector('[data-parent-help]');
  if (!typeSelect || !parentSelect) return;

  const selected = typeSelect.options[typeSelect.selectedIndex];
  const expectedParentType = selected ? selected.dataset.parentType : '';

  let firstAllowed = '';
  Array.from(parentSelect.options).forEach((option) => {
    const optionType = option.dataset.type || '';
    const allowed = expectedParentType === '' ? option.value === '' : optionType === expectedParentType;
    option.hidden = !allowed;
    option.disabled = !allowed;
    if (allowed && firstAllowed === '') firstAllowed = option.value;
  });

  if (expectedParentType === '') {
    parentSelect.value = '';
    if (parentRow) parentRow.classList.add('is-muted');
    if (parentHelp) parentHelp.textContent = 'Организация является верхним уровнем и не требует родителя.';
    return;
  }

  if (parentRow) parentRow.classList.remove('is-muted');
  const current = parentSelect.options[parentSelect.selectedIndex];
  if (!current || current.disabled) parentSelect.value = firstAllowed;

  const titles = { organization: 'организация', site: 'участок', stand: 'стенд' };
  if (parentHelp) parentHelp.textContent = 'Для выбранного типа родителем должен быть: ' + (titles[expectedParentType] || expectedParentType) + '.';
}

document.addEventListener('change', function (event) {
  if (event.target.matches('[data-object-type]')) updateObjectParentOptions();
});

document.addEventListener('DOMContentLoaded', updateObjectParentOptions);

function attachCSRFToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  const token = meta ? meta.getAttribute('content') : '';
  if (!token) return;
  document.querySelectorAll('form').forEach((form) => {
    const method = (form.getAttribute('method') || 'get').toLowerCase();
    if (method !== 'post') return;
    if (form.querySelector('input[name="_csrf"]')) return;
    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = '_csrf';
    input.value = token;
    form.appendChild(input);
  });
}

document.addEventListener('DOMContentLoaded', attachCSRFToken);
