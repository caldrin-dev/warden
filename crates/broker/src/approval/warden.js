// warden approval UI: WebAuthn glue for the enrollment, approval and grants
// pages, and the live refresh of the pending and grants pages. Served as
// /static/warden.js; the pages carry no inline script.
'use strict';

(() => {
  // --- base64url <-> ArrayBuffer -------------------------------------------

  const fromB64u = (text) => {
    const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  };

  const toB64u = (buffer) => {
    const bytes = new Uint8Array(buffer);
    let bin = '';
    for (const byte of bytes) bin += String.fromCharCode(byte);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };

  // --- requests --------------------------------------------------------------

  const show = (text, ok) => {
    const result = document.getElementById('result');
    if (!result) return;
    result.textContent = text;
    result.classList.toggle('ok', ok);
    result.classList.toggle('err', !ok);
  };

  const post = async (path, body) => {
    const response = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let data = {};
    try {
      data = await response.json();
    } catch (_) {
      data = {};
    }
    if (!response.ok) {
      const failure = new Error(data.error || `HTTP ${response.status}`);
      failure.status = response.status;
      throw failure;
    }
    return data;
  };

  // --- WebAuthn ---------------------------------------------------------------

  const createCredential = async (options) => {
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64u(publicKey.challenge);
    publicKey.user.id = fromB64u(publicKey.user.id);
    for (const cred of publicKey.excludeCredentials || []) cred.id = fromB64u(cred.id);
    const cred = await navigator.credentials.create({ publicKey });
    return {
      id: cred.id,
      rawId: toB64u(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: toB64u(cred.response.attestationObject),
        clientDataJSON: toB64u(cred.response.clientDataJSON),
        transports: cred.response.getTransports ? cred.response.getTransports() : undefined,
      },
      extensions: cred.getClientExtensionResults(),
    };
  };

  const getAssertion = async (options) => {
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64u(publicKey.challenge);
    for (const cred of publicKey.allowCredentials || []) cred.id = fromB64u(cred.id);
    const cred = await navigator.credentials.get({ publicKey });
    const response = cred.response;
    return {
      id: cred.id,
      rawId: toB64u(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: toB64u(response.authenticatorData),
        clientDataJSON: toB64u(response.clientDataJSON),
        signature: toB64u(response.signature),
        userHandle: response.userHandle ? toB64u(response.userHandle) : null,
      },
      extensions: cred.getClientExtensionResults(),
    };
  };

  const busy = (buttons, on) => {
    for (const button of buttons) if (button) button.disabled = on;
  };

  // The buttons that fill in the duration `field`. The one that matches it is marked.
  const wirePresets = (presets, field) => {
    for (const preset of presets) {
      preset.addEventListener('click', () => {
        field.value = preset.dataset.window;
        field.dispatchEvent(new Event('input', { bubbles: true }));
      });
    }
    field.addEventListener('input', () => {
      for (const preset of presets) {
        preset.setAttribute('aria-pressed', String(preset.dataset.window === field.value.trim()));
      }
    });
  };

  // --- approval page ------------------------------------------------------------

  const setupApproval = () => {
    const stop = document.getElementById('stop-operation');
    stop?.addEventListener('click', async () => {
      busy([stop], true);
      try {
        const done = await post(window.location.pathname + '/revoke', {});
        document.querySelector('#approval .expiry').textContent = 'Further steps stopped';
        show(done.message, true);
        stop.remove();
      } catch (error) {
        show(error.message, false);
        busy([stop], false);
      }
    });
    const approve = document.getElementById('approve');
    const deny = document.getElementById('deny');
    const approval = document.getElementById('approval');
    if (!deny || !approval) return;
    const base = window.location.pathname.replace(/\/+$/, '');

    const duration = document.getElementById('grant-window');
    const presets = approval.querySelectorAll('button[data-window]');
    const setupRule = document.getElementById('set-up-rule');
    const save = document.getElementById('save-proxy-rule');
    const options = approval.querySelectorAll('#rule-duration, #rule-uses, #rule-advance');
    const controls = [approve, deny, duration, setupRule, save, ...options, ...presets];
    if (duration) {
      wirePresets(presets, duration);
      duration.addEventListener('input', () => {
        const value = document.getElementById('window-value');
        if (value) value.textContent = duration.value.trim() || 'Choose duration';
      });
    }
    let expired = false;
    let timer;
    const complete = (done, approved) => {
      if (!done.message) throw new Error('Decision unknown. Check Access before retrying.');
      window.clearTimeout(timer);
      if (approval.dataset.operation) {
        window.location.reload();
        return;
      }
      const status = el('p', 'receipt-status', done.message);
      status.tabIndex = -1;
      approval.querySelector('.expiry').replaceWith(status);
      const prompts = approval.querySelectorAll('.prompt');
      prompts[0].textContent = 'Request for ';
      prompts[1].remove();
      // There is nothing left to choose, or to say of denying. A denial grants nothing, so it
      // leaves nothing out; the chip stays, as it describes the list below it.
      approval.querySelector('.choice-links')?.remove();
      approval.querySelector('.already-held')?.remove();
      if (!approved) approval.querySelector('.left-out')?.remove();

      const panel = approval.lastElementChild;
      const details = panel.querySelector('.disclosure');
      details.open = false;
      const actions = el('div', 'actions');
      const link = (href, label, style) => {
        const anchor = el('a', 'btn ' + style, label);
        anchor.href = href;
        actions.append(anchor);
      };
      panel.replaceChildren();
      if (approved) {
        if (Number.isSafeInteger(done.not_after)) {
          const end = new Date(done.not_after * 1000);
          panel.append(el('p', 'receipt-row', 'Grant expiry', el('strong', '',
            end.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }))));
        }
        panel.append(el('p', 'receipt-row', 'Automatic approval', el('strong', '', 'No rule added')));
        link('/grants', 'View access', 'approve');
      }
      link('/pending', 'Back to requests', approved ? 'ghost' : 'approve');
      panel.append(details, actions);
      panel.scrollTop = 0;
      status.focus();
      window.scrollTo(0, 0);
    };

    setupRule?.addEventListener('click', () => {
      const params = new URLSearchParams({ window: duration.value.trim() });
      window.location.assign(`${base}/automatic?${params}`);
    });

    save?.addEventListener('click', async () => {
      busy(controls, true);
      try {
        const choice = {
          target: approval.dataset.target,
          duration: Number(document.getElementById('rule-duration').value),
          uses: Number(document.getElementById('rule-uses').value),
          advance: document.getElementById('rule-advance')?.checked ?? false,
        };
        const begun = await post(base + '/automatic/begin', choice);
        show('Confirm the rule with your passkey…', true);
        const credential = await getAssertion(begun.options);
        await post(base + '/automatic/finish', { ...choice, ceremony: begun.ceremony, credential });
        window.location.assign('/grants');
      } catch (error) {
        show(error.message, false);
        busy(controls, expired);
      }
    });

    approve?.addEventListener('click', async () => {
      busy(controls, true);
      try {
        const chosen = duration.value.trim();
        if (!chosen) throw new Error('Enter how long to grant access for.');
        // The digest of the destination shown on this page: the server refuses
        // to approve if the policy of the target or secret changed since.
        const begun = await post(`${base}/begin`, {
          window: chosen,
          target: approval.dataset.target,
          // What this page shows of the request; left out when that is all of it.
          keep: approval.dataset.keep && JSON.parse(approval.dataset.keep),
        });
        show('Confirm with your passkey…', true);
        const credential = await getAssertion(begun.options);
        const done = await post(`${base}/finish`, { ceremony: begun.ceremony, credential });
        complete(done, true);
      } catch (error) {
        show(error.message, false);
        busy(controls, expired);
      }
    });

    deny.addEventListener('click', async () => {
      busy(controls, true);
      try {
        const done = await post(`${base}/deny`, {});
        complete(done, false);
      } catch (error) {
        show(error.message, false);
        busy(controls, expired);
      }
    });

    const countdown = document.getElementById('countdown');
    if (countdown) {
      const deadline = Date.now() + Number(countdown.dataset.remaining) * 1000;
      const tick = () => {
        const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
        const mins = Math.floor(left / 60);
        const secs = String(left % 60).padStart(2, '0');
        countdown.textContent = left > 0 ? `expires in ${mins}:${secs}` : 'expired';
        expired = left === 0;
        if (expired) busy(controls, true);
        else timer = window.setTimeout(tick, 1000);
      };
      tick();
    }
  };

  /** The page of a request that cannot be approved beside an unreadable grant: Deny alone. */
  const setupDenyOnly = () => {
    const deny = document.getElementById('deny');
    if (!deny || document.getElementById('approval')) return;
    const base = window.location.pathname.replace(/\/+$/, '');
    deny.addEventListener('click', async () => {
      busy([deny], true);
      try {
        const done = await post(`${base}/deny`, {});
        if (!done.message) throw new Error('Decision unknown. Check Pending before retrying.');
        const main = deny.closest('main');
        const status = el('p', 'receipt-status', done.message);
        status.tabIndex = -1;
        const heading = main.querySelector('h1');
        document.title = document.title.replace(heading.textContent, 'Request denied');
        heading.textContent = 'Request denied';
        // What it said of approving no longer applies. Access still shows the grant.
        main.querySelector('h1 + p').replaceWith(status);
        const back = el('a', 'btn ghost', 'Back to requests');
        back.href = '/pending';
        document.getElementById('result').remove();
        deny.replaceWith(back);
        status.focus();
      } catch (error) {
        show(error.message, false);
        busy([deny], false);
      }
    });
  };

  const setupAutomaticRules = () => {
    if (window.location.pathname === '/grants') {
      const notice = sessionStorage.getItem('warden-rule-stop');
      if (notice) {
        sessionStorage.removeItem('warden-rule-stop');
        show(notice, true);
      }
    }
    const enable = document.getElementById('enable-rule');
    const inputs = document.querySelectorAll('.rule-form input, .rule-form button');
    for (const form of document.querySelectorAll('.rule-form')) {
      // The passkey signs the last server-rendered review. Never let an
      // unsubmitted duration or end date appear to be part of that review.
      if (enable) form.addEventListener('input', () => {
        enable.disabled = true;
        show('Review the new limits before saving.', false);
      });
      const cap = form.querySelector('#rule-cap');
      if (cap) wirePresets(form.querySelectorAll('button[data-window]'), cap);
      const date = form.querySelector('#rule-end');
      const seconds = form.querySelector('[name="expires_at"]');
      if (!date || !seconds) continue;
      if (date.dataset.end) {
        const end = new Date(Number(date.dataset.end) * 1000);
        end.setMinutes(end.getMinutes() - end.getTimezoneOffset());
        date.value = end.toISOString().slice(0, 16);
      }
      form.addEventListener('submit', () => {
        seconds.disabled = !date.value;
        if (date.value) seconds.value = String(new Date(date.value).getTime() / 1000);
      });
    }
    enable?.addEventListener('click', async () => {
      busy([enable, ...inputs], true);
      try {
        const input = JSON.parse(enable.dataset.input);
        const started = await post('/automatic/begin', { input, digest: enable.dataset.digest });
        show('Confirm with your passkey…', true);
        const credential = await getAssertion(started.options);
        const result = await post('/automatic/finish', { input, credential, ceremony: started.ceremony });
        show(result.message, true);
        window.location.assign('/grants');
      } catch (error) {
        show(error.message, false);
        busy([enable, ...inputs], false);
        // The end date is inserted as seconds only when the form is submitted.
        for (const seconds of document.querySelectorAll('.rule-form [name="expires_at"]')) seconds.disabled = true;
      }
    });
    for (const button of document.querySelectorAll('button[data-remove-rule]')) {
      button.addEventListener('click', () => {
        const dialog = button.closest('.rule-card').querySelector('dialog');
        dialog.showModal();
        dialog.querySelector('form[method="dialog"] button').focus();
      });
    }
    for (const button of document.querySelectorAll('button[data-stop-rule]')) {
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          const result = await post(button.dataset.stopRule, {});
          show(result.message, true);
          const card = button.closest('.rule-card');
          if (window.location.pathname === '/grants') {
            sessionStorage.setItem('warden-rule-stop', result.message);
            window.location.reload();
          } else if (card && button.dataset.stopRule.endsWith('/delete')) card.remove();
          else if (card) window.location.reload();
        } catch (error) {
          const errorBox = button.closest('dialog')?.querySelector('.result');
          if (errorBox) errorBox.textContent = error.message;
          else show(error.message, false);
          button.disabled = false;
        }
      });
    }
  };

  // --- grants page --------------------------------------------------------------

  const setupGrants = () => {
    for (const button of document.querySelectorAll('button.revoke[data-grant]')) {
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          const done = await post(`/grants/${encodeURIComponent(button.dataset.grant)}/revoke`, {});
          show(done.message, true);
          window.location.reload();
        } catch (error) {
          show(error.message, false);
          button.disabled = false;
        }
      });
    }
    // Renewing asks for a new approval: on to its page, for the passkey.
    for (const button of document.querySelectorAll('button.renew')) {
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          const opened = await post(`/grants/${encodeURIComponent(button.dataset.grant)}/renew`, {});
          window.location.assign(opened.link);
        } catch (error) {
          show(error.message, false);
          button.disabled = false;
        }
      });
    }
  };

  // --- polling ------------------------------------------------------------------

  const LIVE_PERIOD_MS = 5000;

  /** Polls `path` while the page is visible, with one request at a time, and hands
   *  each answer to `apply`. A 401 or 403 stops it, and so does calling the `stop`
   *  it returns. Offline or a bad answer keeps what is shown and tries again.
   *  `report`, if given, hears how each poll went: 'ok', 'failing' or 'stopped'. */
  const pollEvery = (path, apply, report = () => {}) => {
    let timer = null;
    let inFlight = false;
    let stopped = false;

    const schedule = () => {
      window.clearTimeout(timer);
      timer = null;
      if (!stopped && document.visibilityState === 'visible') {
        timer = window.setTimeout(poll, LIVE_PERIOD_MS);
      }
    };

    async function poll() {
      if (inFlight || stopped) return;
      inFlight = true;
      try {
        const response = await fetch(path, {
          credentials: 'same-origin',
          cache: 'no-store',
          headers: { Accept: 'application/json' },
        });
        if (response.status === 401 || response.status === 403) {
          stopped = true;
          report('stopped');
        } else if (response.ok) {
          await apply(await response.json());
          report('ok');
        } else {
          report('failing');
        }
      } catch (_) {
        // Offline or a bad answer: keep what is shown and try again later.
        report('failing');
      } finally {
        inFlight = false;
        schedule();
      }
    }

    document.addEventListener('visibilitychange', () => {
      window.clearTimeout(timer);
      timer = null;
      if (document.visibilityState === 'visible') poll();
    });
    schedule();
    return () => {
      stopped = true;
    };
  };

  // --- pending page -------------------------------------------------------------
  // Polling only reads which requests are waiting; it changes nothing, and no token
  // is replaced except by the owner pressing Approve…. The markup always comes from
  // the server.
  //
  // A refresh must never change what a tap lands on. So a request that ends stays
  // where it is, marked and with its buttons disabled, and goes only while the page
  // is hidden or when no card with live buttons is left. New cards go at the end,
  // and their buttons wake up a moment later, in case a tap was already on its way
  // to that spot. What the page says is overlaid, not in the flow, and takes the taps
  // on it: when it goes, the buttons it may have covered also wake up a moment later.
  // Nothing here moves focus or scrolls, except swapMain, which replaces the
  // whole page (the server's clock changed, or the list was or becomes empty) and
  // then puts focus back.

  const CARD_ARM_MS = 1000;
  const SAID_FADES_MS = 8000;

  const setupPending = () => {
    if (!document.querySelector('main[data-pending]')) return;
    const deadlines = new WeakMap();
    // Requests known to have ended: a stale answer must not bring their cards back.
    const over = new Set();
    const armedUntil = new WeakMap();
    let refreshing = false;
    let fading = null;

    const cards = () => [...document.querySelectorAll('section.pending')];
    const live = (card) => !card.classList.contains('ended');
    const acting = () => Boolean(document.querySelector('section.pending[data-acting]'));
    const buttons = (card) => [card.querySelector('button.approve'), card.querySelector('button.deny')];

    /** Marks `card` as over, in place: nothing about its size changes. */
    const endCard = (card, word) => {
      card.classList.add('ended');
      busy(buttons(card), true);
      const remaining = card.querySelector('.remaining');
      if (remaining) remaining.textContent = `(${word})`;
    };

    const finish = (card, word) => {
      over.add(card.dataset.request);
      delete card.dataset.byClock;
      endCard(card, word);
    };

    const setRemaining = (card, seconds) => {
      deadlines.set(card, Date.now() + seconds * 1000);
    };

    /** Keeps `card`'s buttons from taking a tap for a moment. */
    const arm = (card) => {
      if (!live(card) || card.dataset.acting) return;
      armedUntil.set(card, Date.now() + CARD_ARM_MS);
      busy(buttons(card), true);
      window.setTimeout(() => {
        if (live(card) && !card.dataset.acting && Date.now() >= armedUntil.get(card)) {
          busy(buttons(card), false);
        }
      }, CARD_ARM_MS);
    };

    /** Clears what the page says, if anything. */
    const clearSaid = () => {
      window.clearTimeout(fading);
      const result = document.getElementById('result');
      if (!result || !result.textContent) return;
      result.textContent = '';
      result.classList.remove('ok', 'err');
      cards().forEach(arm);
    };

    /** Says `text`. Only what the owner needs nothing further from fades by itself:
     *  a warning stays until they dismiss it or do something else. */
    const say = (text, ok, fades = false) => {
      window.clearTimeout(fading);
      show(text, ok);
      if (fades) fading = window.setTimeout(clearSaid, SAID_FADES_MS);
    };

    /** Replaces the page's `main` with `fresh`, keeping what the page says. */
    const swapMain = (shown, fresh) => {
      for (const id of ['result', 'live-state']) {
        const said = shown.querySelector(`#${id}`);
        const keep = fresh.querySelector(`#${id}`);
        if (said && keep) {
          keep.textContent = said.textContent;
          keep.className = said.className;
        }
      }
      const cardOf = (id) => cards().find((card) => card.dataset.request === id);
      const opened = cards().map((card) => [card.dataset.request,
        [...card.querySelectorAll('details')].map((details) => details.open)]);
      const focused = shown.contains(document.activeElement) ? document.activeElement : null;
      const from = focused && focused.closest('section.pending');
      const summary = from ? [...from.querySelectorAll('summary')].indexOf(focused) : -1;
      shown.replaceWith(document.importNode(fresh, true));
      for (const node of document.querySelectorAll('main time[datetime]')) localTime(node);
      for (const card of cards()) wireCard(card, true);
      for (const [id, states] of opened) {
        const card = cardOf(id);
        if (!card) continue;
        card.querySelectorAll('details').forEach((details, i) => { details.open = Boolean(states[i]); });
      }
      if (!focused) return;
      // The one place that moves focus, as what had it is gone: to the same details, or
      // from Deny to Deny of the same request once it wakes up, unless the owner has
      // moved on, else to the title. Never from something else to Deny: a key pressed
      // for the one would then deny the request.
      const card = from && cardOf(from.dataset.request);
      const details = card && summary >= 0 ? card.querySelectorAll('summary')[summary] : null;
      if (details) {
        details.focus({ preventScroll: true });
        return;
      }
      const deny = card && focused.matches('button.deny') ? card.querySelector('button.deny') : null;
      if (deny) {
        window.setTimeout(() => {
          if (document.activeElement === document.body) deny.focus({ preventScroll: true });
        }, CARD_ARM_MS);
        return;
      }
      const title = document.querySelector('main h1');
      if (!title) return;
      title.setAttribute('tabindex', '-1');
      title.focus({ preventScroll: true });
    };

    /** Brings in what only the server can draw. Never under an action in progress,
     *  also if one started during the fetch: the next poll comes back to it. A failure
     *  is the caller's to report. */
    const refresh = async () => {
      if (refreshing || acting()) return;
      refreshing = true;
      try {
        const response = await fetch('/pending', { credentials: 'same-origin', cache: 'no-store' });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const parsed = new DOMParser().parseFromString(await response.text(), 'text/html');
        const fresh = parsed.querySelector('main[data-pending]');
        const shown = document.querySelector('main[data-pending]');
        if (!fresh || !shown) throw new Error('not the pending page');
        if (acting()) return;
        const onPage = new Set(cards().map((card) => card.dataset.request));
        const incoming = [...fresh.querySelectorAll('section.pending')];
        if (fresh.dataset.clock !== shown.dataset.clock) {
          // The server's clock went wrong or was set right: every card changes what it
          // offers. The new buttons wake up a moment later, like those of a new card.
          for (const card of incoming) if (over.has(card.dataset.request)) card.remove();
          swapMain(shown, fresh);
          return;
        }
        const added = incoming.filter(
          (card) => !onPage.has(card.dataset.request) && !over.has(card.dataset.request));
        if (!incoming.length) {
          // Nothing is waiting on the server. With live buttons here the next poll
          // decides about them first.
          if (shown.dataset.pending === 'list' && !cards().some(live)) swapMain(shown, fresh);
        } else if (!cards().length) {
          // No card here to put them after: the empty state, or a list whose ended
          // cards went while the page was hidden.
          if (!added.length) return;
          for (const card of incoming) if (!added.includes(card)) card.remove();
          swapMain(shown, fresh);
        } else {
          for (const card of added) {
            const node = document.importNode(card, true);
            cards().pop().after(node);
            for (const time of node.querySelectorAll('time[datetime]')) localTime(time);
            wireCard(node, true);
          }
        }
      } finally {
        refreshing = false;
      }
    };

    /** Says when the list may be out of date, only when that changes. A note that
     *  goes may have covered buttons. */
    const reportLive = (state) => {
      const note = document.getElementById('live-state');
      if (!note) return;
      const text = {
        ok: '',
        failing: 'This list is not updating right now. warden keeps trying.',
        stopped: 'This list has stopped updating. Reload the page to see what is waiting.',
      }[state];
      if (note.textContent === text) return;
      note.textContent = text;
      if (!text) cards().forEach(arm);
    };

    /** With no live button left, the server's empty state can take over. */
    const settle = () => {
      if (!cards().some(live)) refresh().catch(() => reportLive('failing'));
    };

    const wireCard = (card, armed) => {
      const remaining = card.querySelector('.remaining');
      // Without a time left, the server's clock is wrong or the request cannot be read:
      // no countdown yet, and only Deny.
      if (remaining && remaining.dataset.remaining) {
        setRemaining(card, Number(remaining.dataset.remaining));
      }
      const [approve, deny] = buttons(card);
      if (armed) arm(card);
      const act = (action, done) => async () => {
        card.dataset.acting = 'yes';
        busy([approve, deny], true);
        try {
          done(await post(`/pending/${encodeURIComponent(card.dataset.request)}/${action}`, {}));
        } catch (error) {
          say(error.message, false);
          // 404: decided, expired, cancelled or unknown by now.
          if (error.status === 404) finish(card, 'ended');
          else if (live(card)) busy([approve, deny], false);
        } finally {
          delete card.dataset.acting;
        }
        settle();
      };
      // Opening gives this request a new approval link, and the old one stops
      // working; the decision is made on the page it leads to.
      if (approve) {
        approve.addEventListener('click', act('open', (opened) => {
          window.location.assign(opened.link);
        }));
      }
      deny.addEventListener('click', act('deny', (denied) => {
        // Anything more than this says something is wrong: it stays.
        say(denied.message, true, denied.message === 'Denied.');
        finish(card, 'denied');
      }));
    };

    /** Keeps "(in N min)" true. A card whose time is up is marked by the clock alone
     *  until the next answer settles it, as this device's clock may be wrong. */
    const tick = () => {
      for (const card of cards().filter((c) => live(c) && deadlines.has(c))) {
        const left = Math.ceil((deadlines.get(card) - Date.now()) / 1000);
        const remaining = card.querySelector('.remaining');
        if (left > 0) {
          if (remaining) remaining.textContent = `(in ${Math.ceil(left / 60)} min)`;
        } else if (!card.dataset.acting) {
          card.dataset.byClock = 'yes';
          endCard(card, 'expired');
        }
      }
    };

    const apply = async (data) => {
      const waiting = new Map((data.requests || []).map((r) => [r.id, r.remaining]));
      for (const card of cards()) {
        const id = card.dataset.request;
        if (!waiting.has(id)) {
          if (!over.has(id)) finish(card, card.dataset.byClock ? 'expired' : 'ended');
        } else if (!over.has(id)) {
          // No time left is given for an expiry that the server cannot read either.
          if (data.clock_wrong || waiting.get(id) === null) deadlines.delete(card);
          else setRemaining(card, waiting.get(id));
          if (card.dataset.byClock) {
            delete card.dataset.byClock;
            card.classList.remove('ended');
            busy(buttons(card), false);
          }
        }
      }
      tick();
      const onPage = new Set(cards().map((card) => card.dataset.request));
      const added = [...waiting.keys()].some((id) => !onPage.has(id) && !over.has(id));
      const shown = document.querySelector('main[data-pending]');
      const bare = shown && shown.dataset.pending === 'list' && !cards().some(live);
      const turned = shown && Boolean(data.clock_wrong) !== (shown.dataset.clock === 'wrong');
      // A failure here reaches the poller, which reports it.
      if (added || bare || turned) await refresh();
    };

    // Back from the approval page must not show this page as it was left: the
    // buttons may still be disabled.
    window.addEventListener('pageshow', (event) => {
      if (event.persisted) window.location.reload();
    });
    // Nothing can be tapped while the page is hidden, so the ended cards can go.
    // Coming back polls at once, which brings in the empty state if it is due.
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') {
        for (const card of cards()) if (!live(card)) card.remove();
      }
    });
    // The overlaid message takes the tap that dismisses it.
    document.addEventListener('click', (event) => {
      if (event.target.closest && event.target.closest('#result')) clearSaid();
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') clearSaid();
    });
    for (const node of document.querySelectorAll('main time[datetime]')) localTime(node);
    for (const card of cards()) wireCard(card, false);
    window.setInterval(tick, 1000);
    pollEvery('/pending/live', apply, reportLive);
  };

  // --- live activity on the grants page --------------------------------------------
  // Mirrors `live_area` in pages.rs, which renders the same markup for the
  // first paint and for viewers without script.

  /** `bytes` in pages.rs: powers of 1000, rounded down to a tenth. */
  const bytes = (n) => {
    if (n < 1000) return `${n} B`;
    const [divisor, unit] = n < 1000000 ? [100, 'KB'] : [100000, 'MB'];
    const tenths = Math.floor(n / divisor);
    return `${Math.floor(tenths / 10)}.${tenths % 10} ${unit}`;
  };

  const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;

  /** `idle_label` in pages.rs: how long a session has been quiet, rounded down. */
  const idleLabel = (secs) => {
    if (secs < 5) return 'Active now';
    if (secs < 60) return `Idle ${secs} s`;
    if (secs < 3600) return `Idle ${Math.floor(secs / 60)} min`;
    const hours = `Idle ${Math.floor(secs / 3600)} h`;
    const minutes = Math.floor((secs % 3600) / 60);
    return minutes ? `${hours} ${minutes} min` : hours;
  };

  const el = (tag, className, ...children) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    for (const child of children) {
      node.append(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  };

  /** Shows a <time> in the viewer's local time, from its `datetime`. */
  const localTime = (node) => {
    const date = new Date(node.dateTime);
    if (Number.isNaN(date.getTime())) return;
    node.textContent = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  /** `clock` in pages.rs: a <time> for Unix seconds `ts`, in local time. */
  const clock = (ts) => {
    const node = el('time', '');
    node.dateTime = new Date(ts * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    localTime(node);
    return node;
  };

  const renderLive = (area, live) => {
    const sessions = live.relay_sessions;
    const calls = live.proxy_calls;
    const parts = [];
    if (sessions.length) parts.push(`${count(sessions.length, 'session', 'sessions')} open`);
    if (calls.length) parts.push(`${count(calls.length, 'call', 'calls')} in flight`);
    if (!parts.length) {
      const idle = area.dataset.kind === 'relay' ? 'No sessions open' : 'No calls in flight';
      area.replaceChildren(el('p', 'detail', idle));
      return;
    }
    const list = el('ul', 'live-list');
    list.setAttribute('role', 'list');
    for (const session of sessions) {
      list.append(el('li', '',
        el('span', '', 'Session since ', clock(session.started_at)),
        el('span', '',
          el('span', 'nowrap', `${bytes(session.bytes_to_target)} to target`),
          ' · ',
          el('span', 'nowrap', `${bytes(session.bytes_from_target)} from target`)),
        el('span', 'nowrap idle', idleLabel(session.idle_secs))));
    }
    for (const call of calls) {
      list.append(el('li', '',
        el('code', '', el('bdi', 'said', `${call.method} ${call.path}`)),
        el('span', '', 'since ', clock(call.started_at))));
    }
    area.replaceChildren(el('p', 'live', parts.join(' · ')), list);
  };

  /** What `renderLive` shows for `live`, without the idle times, which change on
   *  every poll and are updated in place by `updateIdle`. */
  const liveKey = (live) => JSON.stringify([
    live.relay_sessions.map((s) => [s.started_at, s.bytes_to_target, s.bytes_from_target]),
    live.proxy_calls,
  ]);

  /** Writes only the idle times that changed, so that a selection in the
   *  rest of the card survives. The sessions are those last rendered, in order. */
  const updateIdle = (area, live) => {
    const nodes = area.querySelectorAll('.idle');
    live.relay_sessions.forEach((session, i) => {
      const text = idleLabel(session.idle_secs);
      if (nodes[i] && nodes[i].textContent !== text) nodes[i].textContent = text;
    });
  };

  /** Session storage key: the grants a reload was last made to show. */
  const RELOADED_FOR = 'warden.live.reloadedFor';

  /** Removes the grant cards `cards`. Focus inside one of them moves to
   *  the Revoke button of the nearest card that stays, after it, else
   *  before it, else to the page heading. */
  const removeCards = (cards) => {
    const focused = cards.find((card) => card.contains(document.activeElement));
    let target = null;
    if (focused) {
      const gone = new Set(cards);
      const staying = (step) => {
        let node = focused[step];
        while (node && (!node.matches('section.grant') || gone.has(node))) node = node[step];
        return node;
      };
      const near = staying('nextElementSibling') || staying('previousElementSibling');
      target = near && near.querySelector('button.revoke');
      if (!target) {
        target = document.querySelector('main h1');
        if (target && !target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
      }
    }
    for (const card of cards) card.remove();
    if (target) target.focus();
  };

  /** Whether to reload to show the grants `ids`, which have no card: once
   *  for a given set, so a page that still lacks them cannot loop. Without
   *  session storage there is no such guard, so no reload. */
  const reloadOnceFor = (ids) => {
    const key = [...ids].sort().join(' ');
    try {
      if (window.sessionStorage.getItem(RELOADED_FOR) === key) return false;
      window.sessionStorage.setItem(RELOADED_FOR, key);
      return true;
    } catch (_) {
      return false;
    }
  };

  const setupLive = () => {
    if (!document.querySelector('main.access')) return;
    for (const node of document.querySelectorAll('main time[datetime]')) localTime(node);

    // Session storage key: this page was reloaded because the server's clock changed.
    const TURNED = 'warden.live.clockTurned';
    try {
      if (window.sessionStorage.getItem(TURNED)) {
        window.sessionStorage.removeItem(TURNED);
        // The cards moved under a tap that may have been on its way.
        const buttons = document.querySelectorAll(
          'button.revoke, button.renew, button[data-stop-rule], button[data-remove-rule]');
        busy(buttons, true);
        window.setTimeout(() => busy(buttons, false), CARD_ARM_MS);
      }
    } catch (_) {
      // Without session storage the page works, with no rest after such a reload.
    }

    const shown = new Map();
    let stop = () => {};

    const apply = (data) => {
      // Keep the removal prompt in place until the owner has decided.
      if (document.querySelector('.rule-confirm[open], button[data-stop-rule]:disabled')) return;
      // The server's clock went wrong or was set right: the whole page says so. Never
      // under a revoke in progress (that one reloads itself).
      const isWrong = document.querySelector('main.access').dataset.clock === 'wrong';
      if (Boolean(data.clock_wrong) !== isWrong && !document.querySelector('button.revoke:disabled')) {
        try {
          window.sessionStorage.setItem(TURNED, 'yes');
        } catch (_) {
          // As above.
        }
        stop();
        window.location.reload();
        return;
      }
      const rules = new Map((data.proxy_rules || []).map((rule) => [rule.id, rule]));
      for (const card of document.querySelectorAll('[data-proxy-rule]')) {
        const rule = rules.get(card.dataset.proxyRule);
        if (!rule) {
          card.remove();
          continue;
        }
        rules.delete(rule.id);
        const expiry = rule.expires_in === null ? '' : ' · expires in ' + Math.ceil(rule.expires_in / 60) + ' minutes';
        card.querySelector('[data-rule-balance]').textContent = rule.remaining + ' additional uses left' + expiry;
      }
      const byGrant = new Map((data.grants || []).map((live) => [live.grant_id, live]));
      const ended = [];
      for (const area of document.querySelectorAll('.live-area[data-grant]')) {
        const live = byGrant.get(area.dataset.grant);
        if (!live) {
          // Revoked or expired: never show its last activity as live.
          ended.push(area.closest('section.grant'));
          continue;
        }
        // Nothing live to show on these: the note the server wrote stays.
        if (['cert', 'commit-signing', 'github-token', 'release', 'unreadable'].includes(area.dataset.kind)) continue;
        const key = liveKey(live);
        if (shown.get(area.dataset.grant) === key) {
          updateIdle(area, live);
          continue;
        }
        shown.set(area.dataset.grant, key);
        renderLive(area, live);
      }
      removeCards(ended);
      // Keep polling when only saved rules remain. A matching request
      // can start a grant without the owner leaving this page.
      if (ended.length && !document.querySelector('.live-area[data-grant]')) {
        stop();
        window.location.reload();
        return;
      }
      // A grant approved since the page loaded: reload to show its card,
      // but never under a revoke in progress (that one reloads itself).
      const onPage = new Set(
        [...document.querySelectorAll('.live-area[data-grant]')].map((area) => area.dataset.grant));
      const added = [...byGrant.keys()].filter((id) => !onPage.has(id));
      for (const id of rules.keys()) added.push('proxy-' + id);
      if (added.length && !document.querySelector('button.revoke:disabled') && reloadOnceFor(added)) {
        stop();
        window.location.reload();
      }
    };

    stop = pollEvery('/grants/live', apply);
  };

  // --- enrollment page ------------------------------------------------------------

  const setupEnrollment = () => {
    const enroll = document.getElementById('enroll');
    const code = document.getElementById('code');
    const label = document.getElementById('label');
    if (!enroll || !code || !label) return;
    enroll.addEventListener('click', async () => {
      busy([enroll], true);
      try {
        const begun = await post('/enroll/begin', { code: code.value, label: label.value });
        show('Create the passkey on this device…', true);
        const credential = await createCredential(begun.options);
        const done = await post('/enroll/finish', { ceremony: begun.ceremony, credential });
        show(done.message, true);
      } catch (error) {
        show(error.message, false);
        busy([enroll], false);
      }
    });
  };

  document.addEventListener('DOMContentLoaded', () => {
    setupApproval();
    setupDenyOnly();
    setupAutomaticRules();
    setupGrants();
    setupPending();
    setupLive();
    setupEnrollment();
  });
})();
