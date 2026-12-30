/* Read-only scene selection over the recorded public summaries. No networking. */
(() => {
  'use strict';
  const root = document.getElementById('developer-lab');
  if (!root) return;

  const find = (selector) => root.querySelector(selector);
  const candidates = Array.from(root.querySelectorAll('[data-case]'));
  const viewer = find('#lab-readout');
  const previous = find('[data-back]');
  const forward = find('[data-next]');
  let choice = candidates.find((btn) => btn.getAttribute('aria-pressed') === 'true');
  let position = 0;
  let records = JSON.parse(choice.dataset.records);

  function show(index) {
    position = index;
    const event = records[index];
    const current = position + 1;
    viewer.dataset.via = event.via;
    for (const key of ['title', 'confirmed', 'stored']) {
      find('[data-' + key + ']').textContent = event[key];
    }
    find('[data-name]').textContent = choice.dataset.case;
    find('[data-route]').textContent = event.path;
    find('[data-progress]').textContent = current + ' / ' + records.length;
    find('[data-detail]').textContent = event.text;
    find('[data-announce]').textContent = event.tag + ' · ' + event.path;
    previous.disabled = !position;
    forward.textContent = current === records.length ? forward.dataset.again : forward.dataset.forward;
  }

  for (const candidate of candidates) {
    candidate.addEventListener('click', () => {
      choice.setAttribute('aria-pressed', 'false');
      choice = candidate;
      choice.setAttribute('aria-pressed', 'true');
      records = JSON.parse(choice.dataset.records);
      show(0);
    });
  }

  previous.addEventListener('click', () => {
    show(Math.max(0, position - 1));
    if (previous.disabled) forward.focus({ preventScroll: true });
  });
  forward.addEventListener('click', () => show((position + 1) % records.length));
  show(0);
  find('.dl-options').hidden = false;
  find('.dl-pager').hidden = false;

  if (navigator.clipboard && window.isSecureContext) {
    for (const btn of root.querySelectorAll('.dl-copy')) {
      const original = btn.textContent;
      const code = btn.parentElement.querySelector('code');
      let reset;
      btn.hidden = false;
      btn.setAttribute('aria-live', 'polite');
      btn.addEventListener('click', async () => {
        clearTimeout(reset);
        try {
          await navigator.clipboard.writeText(code.textContent);
          btn.textContent = btn.dataset.copied;
        } catch {
          btn.textContent = btn.dataset.fallback;
        }
        reset = setTimeout(() => { btn.textContent = original; }, 2500);
      });
    }
  }
})();
