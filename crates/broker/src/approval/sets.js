// warden approval UI: the page of a set, where the owner chooses for each permission and
// confirms all of them with one passkey. Part of /static/warden.js, whose helpers it uses.
'use strict';

(() => {
  const { CARD_ARM_MS, busy, el, getAssertion, pollEvery, post, show, wirePresets } = window.wardenParts;

  /** Session storage key: what to say after the page was loaded again to show what changed. */
  const SAID = 'warden.set.said';

  /** The seconds in a duration such as 2h30m. The server checks what it means. */
  const seconds = (text) => [...text.matchAll(/(\d+)([dhms])/g)]
    .reduce((sum, [, n, unit]) => sum + Number(n) * { d: 86400, h: 3600, m: 60, s: 1 }[unit], 0);

  const setupSet = () => {
    const page = document.getElementById('set-approval');
    if (!page) return;
    const approve = document.getElementById('approve-set');
    const deny = document.getElementById('deny-set');
    const base = window.location.pathname.replace(/\/+$/, '');
    const cards = [...page.querySelectorAll('.set-entry')];
    let deciding = false;
    let over = false;
    let passkey = null;
    let follow = null;

    const waiting = () => cards.filter((card) => !card.dataset.ended);
    const field = (card) => card.querySelector('.window-field input');
    const radios = (card) => [...card.querySelectorAll('.choices input')];
    /** What is chosen for `card`: nothing yet is null. One that cannot be approved has no
     *  choice to make: it is left out. */
    const chosen = (card) => {
      const all = radios(card);
      return all.length ? (all.find((radio) => radio.checked) || { value: null }).value : 'leave_out';
    };

    /** Keeps the button and what depends on the choices current. */
    const update = () => {
      for (const card of cards) {
        const rule = card.querySelector('.set-rule');
        if (rule) rule.hidden = chosen(card) !== 'always';
      }
      const left = waiting().filter((card) => chosen(card) === null).length;
      const approved = waiting().filter((card) => !['leave_out', null].includes(chosen(card))).length;
      const ready = !left && approved > 0;
      if (left) approve.textContent = `Choose for ${left} more`;
      else approve.textContent = approved ? `Approve ${approved} of ${waiting().length}` : 'Nothing to approve';
      busy([approve], !ready || deciding || over);
    };

    /** While an answer is on its way nothing can be changed. */
    const hold = (on) => {
      deciding = on;
      for (const card of waiting()) {
        busy([...radios(card), field(card), ...card.querySelectorAll('button')], on);
      }
      busy([deny, ...page.querySelectorAll('.set-all button')], on || over);
      update();
    };

    for (const card of cards) {
      const input = field(card);
      if (!input) continue;
      wirePresets(card.querySelectorAll('button[data-window]'), input);
      input.addEventListener('input', () => {
        const value = input.value.trim();
        card.querySelector('.duration summary strong').textContent = value || 'Choose duration';
        const window_ = card.querySelector('.rule-window');
        if (!window_) return;
        window_.textContent = value;
        card.querySelector('.rule-long').hidden = seconds(value) <= 3600;
      });
      for (const radio of radios(card)) radio.addEventListener('change', update);
    }
    const chooseAll = (value) => {
      for (const card of waiting()) {
        const radio = radios(card).find((one) => one.value === value);
        if (radio) radio.checked = true;
      }
      update();
    };
    document.getElementById('approve-all').addEventListener('click', () => chooseAll('approve'));
    document.getElementById('leave-out-all').addEventListener('click', () => chooseAll('leave_out'));

    /** Leaves only `text` and the ways on: nothing is left to decide here. */
    const finish = (text, approved) => {
      over = true;
      follow.stop();
      passkey?.abort();
      const status = el('p', 'receipt-status', text);
      status.tabIndex = -1;
      const actions = el('div', 'actions');
      const link = (href, label, style) => {
        const anchor = el('a', `btn ${style}`, label);
        anchor.href = href;
        actions.append(anchor);
        // A tap meant for a button that was here must not leave the page.
        anchor.inert = true;
        window.setTimeout(() => { anchor.inert = false; }, CARD_ARM_MS);
      };
      if (approved) link('/grants', 'View access', 'approve');
      link('/pending', 'Back to requests', approved ? 'ghost' : 'approve');
      page.replaceChildren(el('h1', '', 'Permissions decided'), status, actions);
      status.focus();
      window.scrollTo(0, 0);
    };

    /** Says why an answer did nothing. When something changed, the page is loaded again to
     *  show it as it is now. */
    const refused = (error) => {
      if (over) return;
      if (error.status === 409) {
        try {
          window.sessionStorage.setItem(SAID, error.message);
        } catch (_) {
          // Without session storage the page still shows what waits now.
        }
        window.location.reload();
        return;
      }
      show(error.message, false);
      hold(false);
      if (error.status) follow.now();
    };

    approve.addEventListener('click', async () => {
      const entries = waiting().map((card) => {
        const choice = chosen(card);
        const { request: id, target, rule } = card.dataset;
        const window_ = field(card)?.value.trim();
        const made = {
          approve: { approve: { window: window_ } },
          always: { always: { window: window_, rule } },
          leave_out: 'leave_out',
        }[choice];
        return { id, target: target ?? null, choice: made };
      });
      hold(true);
      try {
        const begun = await post(`${base}/begin`, { entries });
        show('Confirm with your passkey…', true);
        passkey = new AbortController();
        const credential = await getAssertion(begun.options, passkey.signal);
        if (over) return;
        const done = await post(`${base}/finish`, { ceremony: begun.ceremony, credential });
        if (!done.message) throw new Error('Decision unknown. Check Access before retrying.');
        finish(done.message, true);
      } catch (error) {
        refused(error);
      }
    });
    deny.addEventListener('click', async () => {
      hold(true);
      try {
        const done = await post(`${base}/deny`, {});
        if (!done.message) throw new Error('Decision unknown. Check Pending before retrying.');
        finish(done.message, false);
      } catch (error) {
        refused(error);
      }
    });

    // A permission that ends without this page keeps its place and says how it ended.
    follow = pollEvery(() => `/pending/live?shown=${waiting().map((card) => card.dataset.request).join(',')}`, (data) => {
      if (over || deciding) return;
      for (const { id, title, text } of data.ended || []) {
        const card = waiting().find((one) => one.dataset.request === id);
        if (!card) continue;
        card.dataset.ended = 'yes';
        card.classList.add('ended');
        busy([...radios(card), field(card), ...card.querySelectorAll('button')], true);
        card.querySelector('.why-ended').textContent = `${title}. ${text}`;
      }
      const left = (data.requests || []).find((one) => waiting().some((card) => card.dataset.request === one.id));
      if (left && left.remaining !== null) {
        document.getElementById('set-expiry').textContent = `expires in ${Math.floor(left.remaining / 60)} min`;
      }
      if (waiting().length) update();
      else finish('None of these permissions waits for you any more.', false);
    });

    try {
      const said = window.sessionStorage.getItem(SAID);
      if (said) {
        window.sessionStorage.removeItem(SAID);
        show(said, false);
      }
    } catch (_) {
      // As above.
    }
    update();
  };

  document.addEventListener('DOMContentLoaded', setupSet);
})();
