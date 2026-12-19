// The browser selects a subset of a fresh, authenticated catalogue. The
// server repeats the lookup for review and both stages of the passkey flow.
(() => {
  'use strict';

  const scopes = ['repository', 'organization', 'account', 'enterprise', 'other'];
  const title = text => text ? text.charAt(0).toUpperCase() + text.slice(1).replaceAll('_', ' ') : 'None';
  const el = (tag, type, text) => {
    const node = document.createElement(tag);
    node.className = type;
    if (text) node.textContent = text;
    return node;
  };
  const rank = level => ['read', 'write', 'admin'].indexOf(level);
  const level = (value, row) => value ? title(value) : row.unrecognized ? 'Unknown' : 'None';

  // Plain-language hints for familiar operations. Eligibility and levels
  // always come from the live report, including for names without hints.
  const hints = new Map([
    ['issues', 'Read issues or change them and post comments.'],
    ['pull_requests', 'Read pull requests or open, edit and review them.'],
    ['contents', 'Read files or change code and merge pull requests.'],
    ['actions', 'Read workflow runs or manage them.'],
    ['workflows', 'Change GitHub Actions workflow files.'],
    ['statuses', 'Read or update commit statuses.'],
    ['checks', 'See check runs on commits or update checks.'],
    ['deployments', 'Read or update deployments.'],
    ['discussions', 'Read or manage discussions.'],
  ]);

  function reason(row, available, installed) {
    if (row.unrecognized) return 'GitHub reported an unfamiliar level. Refresh before choosing.';
    if (row.name === 'metadata') return 'Included by GitHub on every installation token.';
    if (row.scope === 'account') return 'Requires GitHub user authorization.';
    if (!row.app) return 'The app has no permission on GitHub.';
    if (!row.installed) return 'The installation needs an update on GitHub.';
    const notes = [];
    if (rank(row.installed) < rank(row.app)) notes.push(title(row.app) + ' is awaiting approval on GitHub.');
    if (!installed && row.defaultLevel) notes.push('Included by default · ' + title(row.defaultLevel));
    if (!available.length && (!row.defaultLevel || installed)) notes.push('Outside this account’s Warden limits.');
    if (available.some(l => row.sensitive.includes(l))) notes.push('Sensitive access. Review with your passkey.');
    if (row.scope === 'organization') notes.push('Applies to the organization.');
    return notes.join(' ');
  }

  function setup(dialog) {
    const form = dialog.closest('form');
    const installation = form.querySelector('#installation');
    const target = installation || form.querySelector('#rule-repositories');
    const mode = form.querySelector('[name="scheduled"]');
    const extras = form.querySelector('[name="extras"]');
    const revision = form.querySelector('[name="catalogue_revision"]');
    const opener = form.querySelector('.picker-open');
    const get = selector => dialog.querySelector(selector);
    const filters = [...dialog.querySelectorAll('.picker-filters button')];
    const status = get('.picker-status');
    const search = get('.picker-search');
    const list = get('.picker-list');
    const review = get('.picker-review');
    const refresh = get('.picker-refresh');
    const selected = new Map();
    let report = null;
    let pending = null;
    let current = false;
    let filter = 0;
    let timer;
    let owner;
    let identity;
    const context = () => JSON.stringify([target.value, mode.value, form.elements.agent.value]);
    const selectedMode = () => mode.value === (installation ? 'selected' : '');
    const choices = row => row.name === 'metadata' || row.unrecognized ? [] :
      (installation ? row.requestable : row.extras);
    const wire = () => [...selected].sort(([a], [b]) => a.localeCompare(b))
      .map(([name, l]) => name + ':' + l).join(',');

    function buttons(row, available) {
      const group = el('div', 'picker-levels');
      group.setAttribute('role', 'group');
      group.setAttribute('aria-label', title(row.name));
      for (const access of ['', ...available]) {
        const base = !installation && row.defaultLevel ? 'Default' : 'Off';
        const button = el('button', '', access ? title(access) : base);
        button.type = 'button';
        button.dataset.choice = access;
        button.disabled = !current;
        button.setAttribute('aria-pressed', String((selected.get(row.name) || '') === access));
        button.addEventListener('click', () => {
          if (!current || identity !== context()) return;
          if (access) selected.set(row.name, access);
          else selected.delete(row.name);
          if (filter === 3 && !access) {
            render();
            filters[filter].focus();
          } else {
            // Replacing the focused button loses its scroll anchor in
            // short dialogs. Only this group and the counter have changed.
            for (const option of group.children) option.setAttribute('aria-pressed', String(option === button));
            updateCount();
          }
        });
        group.append(button);
      }
      return group;
    }

    function updateCount() {
      get('.picker-count').textContent = selected.size + ' selected';
      review.disabled = !current || !selected.size;
    }

    function render() {
      filters.forEach((b, i) => b.setAttribute('aria-pressed', String(i === filter)));
      updateCount();
      const rows = report?.catalogue.permissions || [];
      const term = search.value.trim().toLowerCase().replaceAll('_', ' ');
      const groups = document.createDocumentFragment();
      for (const scope of scopes) {
        const group = el('div', 'picker-rows');
        for (const row of rows) {
          const hint = hints.get(row.name) || '';
          if (row.scope !== scope ||
              ![scope, title(row.name), hint].some(s => s.toLowerCase().includes(term))) continue;
          const available = choices(row);
          if (filter === 1 && !available.length) continue;
          if (filter === 2 && !row.unrecognized && row.app && row.installed && rank(row.installed) >= rank(row.app)) continue;
          if (filter === 3 && !selected.has(row.name)) continue;
          const item = el('section', 'picker-item');
          item.dataset.name = row.name;
          item.append(el('h3', '', title(row.name)), el('p', 'detail', 'App · ' + level(row.app, row) +
            '    Installed · ' + level(row.installed, row)));
          const note = reason(row, available, !!installation);
          if (hint) item.append(el('p', 'detail', hint));
          if (note) item.append(el('p', 'detail picker-note', note));
          if (available.length) item.append(buttons(row, available));
          group.append(item);
        }
        if (group.childElementCount) groups.append(el('h3', 'label', title(scope) + ' · ' + group.childElementCount), group);
      }
      if (!groups.childElementCount && report) groups.append(el('p', 'detail',
        filter === 3 && !selected.size ? 'No permissions selected.' : 'No matching permissions.'));
      list.replaceChildren(groups);
    }

    async function load() {
      if (!dialog.open || identity !== context() || pending) return;
      const job = new AbortController();
      pending = job;
      const timeout = setTimeout(() => job.abort(), 35000);
      current = false;
      refresh.disabled = true;
      status.textContent = 'Checking GitHub and Warden…';
      render();
      try {
        const response = await fetch('/automatic/github-permissions?owner=' + encodeURIComponent(owner),
          {signal: job.signal, cache: 'no-store', redirect: 'error', credentials: 'same-origin'});
        if (!response.ok) throw new Error();
        const next = await response.json();
        if (pending !== job || identity !== context() || !dialog.open) return;
        if (next.version !== 1 || !/^[a-f0-9]{64}$/.test(next.revision) ||
            !Array.isArray(next.catalogue?.permissions) || !next.catalogue.permissions.length) throw new Error();
        const changed = report && next.revision !== report.revision;
        const removed = [];
        for (const [name, access] of selected) {
          const row = next.catalogue.permissions.find(p => p.name === name);
          if (!row || !choices(row).includes(access)) {
            removed.push(title(name) + ' · ' + title(access));
            selected.delete(name);
          }
        }
        report = next;
        current = true;
        const message = removed.length ? 'Removed from selection · ' + removed.join(', ') :
          changed ? 'Permissions changed. Review your selection.' : 'Updated just now';
        status.textContent = message + (next.catalogue.referenceComplete ? '' :
          ' GitHub’s published list is incomplete. App and installation checked.');
      } catch {
        if (pending === job) status.textContent =
          'Couldn’t verify GitHub access. ' + (report ? 'Showing the last list. ' : '') + 'Refresh to choose access.';
      } finally {
        clearTimeout(timeout);
        if (pending === job) {
          pending = null;
          refresh.disabled = false;
          render();
        }
      }
    }

    function validTarget() {
      if (installation) {
        installation.value = installation.value.trim().toLowerCase();
        if (!/^[a-z0-9][a-z0-9-]{0,38}$/.test(installation.value)) {
          installation.setCustomValidity('Enter one GitHub owner.');
        }
      }
      return form.reportValidity();
    }

    function open() {
      if (!validTarget()) return;
      const entries = target.value.trim().toLowerCase().split(/[\s,]+/).filter(Boolean);
      const accounts = new Set(entries.map(value => installation ? value : value.split('/')[0]));
      owner = [...accounts][0];
      if (accounts.size !== 1 || !/^[a-z0-9][a-z0-9-]{0,38}$/.test(owner) ||
          (!installation && entries.some(s => !/^[^/]+\/[a-z0-9_.-]{1,100}$/.test(s)))) {
        target.setCustomValidity('Choose repositories under one GitHub owner.');
        target.reportValidity();
        return;
      }
      identity = context();
      report = null;
      filter = 0;
      selected.clear();
      search.value = '';
      get('.picker-target').textContent = entries.join(', ');
      get('.picker-agent').textContent = (installation ? 'Installation' : 'Repository rule') + ' · ' + form.elements.agent.value;
      dialog.showModal();
      list.scrollTop = 0;
      load();
      timer = setInterval(() => { if (!document.hidden) load(); }, 60000);
    }

    filters.forEach((button, index) => button.addEventListener('click', () => {
      filter = index;
      render();
      list.scrollTop = 0;
    }));
    search.addEventListener('input', () => { render(); list.scrollTop = 0; });
    search.addEventListener('keydown', event => { if (event.key === 'Enter') event.preventDefault(); });
    opener.addEventListener('click', open);
    refresh.addEventListener('click', load);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
    window.addEventListener('pageshow', event => { if (event.persisted) load(); });
    get('.picker-close').addEventListener('click', () => dialog.close());
    target.addEventListener('input', () => target.setCustomValidity(''));
    dialog.addEventListener('close', () => {
      clearInterval(timer);
      pending?.abort();
      pending = null;
      current = false;
      selected.clear();
      extras.value = '';
      revision.value = '';
      opener.focus();
    });
    form.addEventListener('submit', event => {
      extras.value = '';
      revision.value = '';
      if (installation && !validTarget()) {
        event.preventDefault();
        return;
      }
      if (dialog.open) {
        if (event.submitter !== review || !current || !selectedMode() || identity !== context() || !selected.size) {
          event.preventDefault();
          return;
        }
        extras.value = wire();
        revision.value = report.revision;
      } else if (installation && selectedMode()) {
        event.preventDefault();
        open();
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    for (const dialog of document.querySelectorAll('.github-picker')) setup(dialog);
  });
})();
