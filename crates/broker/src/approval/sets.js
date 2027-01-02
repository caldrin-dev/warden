// warden approval UI: the page of a set, where the owner chooses for each permission and
// confirms all of them with one passkey. Part of /static/warden.js, whose helpers it uses.
'use strict';

(() => {
  const {
    CARD_ARM_MS, busy, el, endReleases, getAssertion, openRequest, openers, pollEvery, post, show, wirePresets,
  } = window.wardenParts;

  /** Session storage key: the refusal to say after the page was loaded again to show what
   *  changed, with the path of that page. */
  const SAID = 'warden.set.said';

  /** The seconds in a duration such as 2h30m, or null if the server would refuse it. */
  const seconds = (text) => {
    const [all, d, h, m] = /^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?$/.exec(text) || [];
    const sum = Number(d || 0) * 86400 + Number(h || 0) * 3600 + Number(m || 0) * 60;
    return all && sum >= 60 && sum <= 365 * 86400 ? sum : null;
  };

  const setupSet = () => {
    const page = document.getElementById('set-approval');
    if (!page) return;
    const approve = document.getElementById('approve-set');
    const deny = document.getElementById('deny-set');
    const base = window.location.pathname.replace(/\/+$/, '');
    const cards = [...page.querySelectorAll('.set-entry')];
    const forAll = [...page.querySelectorAll('[data-choose]')];
    let deciding = false;
    let over = false;
    let passkey = null;
    let follow = null;

    const waiting = () => cards.filter((card) => !card.dataset.ended);
    const field = (card) => card.querySelector('.window-field input');
    const radios = (card) => [...card.querySelectorAll('.choices input')];
    const controls = (card) => [...radios(card), field(card), ...card.querySelectorAll('button')];
    /** What is chosen for `card`: nothing yet is null. One that cannot be approved has no
     *  choice to make: it is left out. */
    const chosen = (card) => {
      const all = radios(card);
      return all.length ? (all.find((radio) => radio.checked) || { value: null }).value : 'leave_out';
    };
    const undecided = () => waiting().filter((card) => chosen(card) === null);

    /** Keeps the button and what depends on the choices current. While a choice is missing
     *  the button leads to it, as it may be anywhere on a long page. */
    const update = () => {
      for (const card of cards) {
        const rule = card.querySelector('.set-rule');
        if (rule) rule.hidden = chosen(card) !== 'always';
      }
      const left = undecided().length;
      const approved = waiting().filter((card) => !['leave_out', null].includes(chosen(card))).length;
      if (left) approve.textContent = `${left} undecided`;
      else if (!approved) approve.textContent = 'Nothing to approve';
      else approve.textContent = cards.length === 1 ? 'Approve' : `Approve ${approved} of ${waiting().length}`;
      if (left) approve.setAttribute('aria-label', `${left} undecided. Go to the next one`);
      else approve.removeAttribute('aria-label');
      approve.classList.toggle('ghost', left > 0);
      approve.classList.toggle('approve', !left);
      busy([approve], (!left && !approved) || deciding || over);
    };

    /** While an answer is on its way nothing can be changed. */
    const hold = (on) => {
      deciding = on;
      for (const card of waiting()) busy(controls(card), on);
      busy([deny, ...forAll], on || over);
      update();
    };

    for (const card of cards) {
      const input = field(card);
      if (!input) continue;
      wirePresets(card.querySelectorAll('button[data-window]'), input);
      input.addEventListener('input', () => {
        const value = input.value.trim();
        input.removeAttribute('aria-invalid');
        card.querySelector('.duration summary strong').textContent = value || 'Choose duration';
        const window_ = card.querySelector('.rule-window');
        if (!window_) return;
        window_.textContent = value;
        card.querySelector('.rule-long').hidden = seconds(value) <= 3600;
      });
      for (const radio of radios(card)) radio.addEventListener('change', update);
    }
    for (const button of forAll) {
      button.addEventListener('click', () => {
        for (const card of waiting()) {
          const radio = radios(card).find((one) => one.value === button.dataset.choose);
          if (radio) radio.checked = true;
        }
        update();
      });
    }

    /** What `card` asks for, as in its title. */
    const asked = (card) => card.querySelector('.asked').textContent.trim().replace(/\s+/g, ' ');

    /** The requests `ids` with what each asks for, which can be said once its card is gone. */
    const remembered = (ids) => ids.map((id) => {
      const card = cards.find((one) => one.dataset.request === id);
      return { id, was: card && asked(card) };
    });

    /** `text` under the numbers and titles that the cards of the `remembered` requests `about`
     *  have here, if it is about some. */
    const named = (text, about) => {
      const names = about.filter(({ was }) => was).map(({ id, was }) => {
        const place = cards.find((one) => one.dataset.request === id)?.querySelector('.place');
        return place ? `${place.textContent} (${was})` : was;
      });
      if (!names.length) return text;
      const all = new Intl.ListFormat('en').format(names);
      return `${all[0].toUpperCase()}${all.slice(1)}: ${text}`;
    };

    /** Leaves only `text` under `title` and the ways on: nothing is left to decide here. */
    const finish = (title, text, approved) => {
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
      page.replaceChildren(el('h1', '', title), status, actions);
      status.focus();
      window.scrollTo(0, 0);
    };

    /** Says why an answer did nothing. When something changed, the page is loaded again to
     *  show it as it is now. */
    const refused = (error) => {
      if (over) return;
      // A failure that is no answer of the server is about none.
      const about = remembered(error.requests || []);
      if (error.status === 409) {
        // The numbers can be others once the page is loaded again.
        try {
          window.sessionStorage.setItem(SAID, JSON.stringify({ path: base, text: error.message, about }));
        } catch (_) {
          // Without session storage the page still shows what waits now.
        }
        window.location.reload();
        return;
      }
      show(named(error.message, about), false);
      hold(false);
      if (error.status) follow.now();
    };

    /** Whether this page is being left for that of one request. */
    let leaving = false;
    for (const opener of openers(page)) {
      // Hidden in the markup, as it does nothing without this script.
      opener.hidden = false;
      opener.addEventListener('click', async () => {
        const id = opener.dataset.open;
        hold(true);
        try {
          await openRequest(id);
          leaving = true;
        } catch (error) {
          error.requests = [id];
          refused(error);
        }
      });
    }
    // Back from there, the browser may show this page as it was left, with nothing enabled.
    window.addEventListener('pageshow', (event) => {
      if (!event.persisted || !leaving) return;
      leaving = false;
      hold(false);
      follow.now();
    });

    /** Leads to the first card without a choice. */
    const toUndecided = () => {
      const [card] = undecided();
      card.scrollIntoView({ block: 'start' });
      radios(card)[0].focus({ preventScroll: true });
    };

    /** Whether every duration to approve can be read, else leads to the first that cannot. */
    const durationsRead = () => {
      const card = waiting().find((one) => chosen(one) !== 'leave_out' && seconds(field(one).value.trim()) === null);
      if (!card) return true;
      const input = field(card);
      card.querySelector('.duration').open = true;
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      show('This duration cannot be read. Use 1m to 365d, e.g. 2h30m.', false);
      return false;
    };

    approve.addEventListener('click', async () => {
      if (undecided().length) {
        toUndecided();
        return;
      }
      if (!durationsRead()) return;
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
        finish('Permissions decided', done.message, true);
      } catch (error) {
        refused(error);
      }
    });
    deny.addEventListener('click', async () => {
      hold(true);
      try {
        const done = await post(`${base}/deny`, {});
        if (!done.message) throw new Error('Decision unknown. Check Pending before retrying.');
        finish('Permissions denied', done.message, false);
      } catch (error) {
        refused(error);
      }
    });

    /** Says in place of the choices of `card` how it ended. */
    const endCard = (card, { text }) => {
      endReleases(card);
      card.dataset.ended = text;
      card.classList.add('ended');
      busy(controls(card), true);
      card.querySelector('.choices .why, .left-over').textContent = card.dataset.ended;
    };

    // Asks about each permission, since one can end without the others.
    follow = pollEvery(() => `/pending/live?shown=${waiting().map((card) => card.dataset.request).join(',')}`, (data) => {
      if (over || deciding) return;
      for (const how of data.ended || []) {
        const card = waiting().find((one) => one.dataset.request === how.id);
        if (card) endCard(card, how);
      }
      if (!waiting().length) {
        const [how, ...others] = new Set(cards.map((card) => card.dataset.ended));
        finish('Nothing left to decide', others.length ? 'None of these permissions waits for you any more.' : how, false);
        return;
      }
      const ids = waiting().map((card) => card.dataset.request);
      const set = (data.requests || []).find(({ members = [] }) => members.some((id) => ids.includes(id)));
      if (set && set.remaining !== null) {
        document.getElementById('set-expiry').textContent = `expires in ${Math.floor(set.remaining / 60)} min`;
      }
      update();
    });

    try {
      const said = window.sessionStorage.getItem(SAID);
      if (said) {
        window.sessionStorage.removeItem(SAID);
        const { path, text, about } = JSON.parse(said);
        // A set that is over is answered with a page that says why itself and runs no script.
        if (path === base) show(named(text, about), false);
      }
    } catch (_) {
      // As above.
    }
    update();
  };

  document.addEventListener('DOMContentLoaded', setupSet);
})();
