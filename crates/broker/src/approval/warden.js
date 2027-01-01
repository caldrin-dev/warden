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
      // The requests of a set that the refusal is about, unless it is about all of it.
      failure.requests = (response.headers.get('warden-request') || '').split(',').filter(Boolean);
      throw failure;
    }
    return data;
  };

  /** Goes to the page of the request or set `id`, by a new link: the old one stops working. */
  const openRequest = async (id) => {
    const { link } = await post(`/pending/${encodeURIComponent(id)}/open`, {});
    window.location.assign(link);
  };

  /** The buttons in `area` that open one request of a set alone. */
  const openers = (area) => [...area.querySelectorAll('[data-open]')];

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

  /** Asks for the passkey. `signal`, if given, takes the question back. */
  const getAssertion = async (options, signal) => {
    const publicKey = options.publicKey;
    publicKey.challenge = fromB64u(publicKey.challenge);
    for (const cred of publicKey.allowCredentials || []) cred.id = fromB64u(cred.id);
    const cred = await navigator.credentials.get({ publicKey, signal });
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

  /** What an approval page warns of. The sensitive line of a GitHub token stands for the note
   *  with the details, which follows its list. The key of an app and what warden knows of the app
   *  are what the owner has to check, so they must be in view like a warning. So must the line that
   *  says that a part of the call of an app is out of sight. So must the number of releases that the
   *  owner approves unseen, which comes after all that the page says of them. */
  const WARNINGS = '.danger-note, .badge.modify, .sensitive-line, .sensitive-note[role="note"], .replaces, '
    + '.app-key, .app-standing, .call-length, .not-signer, .rule-warning, .caller-left, #release-count';

  /** The height of a line of a call with the space around it. */
  const A_LINE = 30;

  /** Where on the page the first line of the text of `node` ends, or 0 if it shows none. */
  const firstLineEnd = (node) => {
    const texts = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    const lines = [];
    while (texts.nextNode()) {
      if (!texts.currentNode.textContent.trim()) continue;
      range.selectNodeContents(texts.currentNode);
      lines.push(...[...range.getClientRects()].filter((line) => line.width && line.height));
    }
    if (!lines.length) return 0;
    const first = lines.reduce((top, line) => (line.top < top.top ? line : top));
    const beside = lines.filter((line) => line.top < first.top + first.height / 2);
    return Math.max(...beside.map((line) => line.bottom)) + window.scrollY;
  };

  /** Lets the decision follow the rest of the page if a warning would be out of sight while the
   *  buttons are not: under the pinned panel, or below the screen beside it. It then has to be
   *  passed on the way to them, whatever the size of the screen and of the text. Says so on the page
   *  of an app's call if any part of that is out of sight. Returns what pins the panel again, for
   *  the receipt. */
  const keepWarningsInView = (approval) => {
    // The server knows already that what this page names is too long for a pinned panel.
    if (approval.classList.contains('unpinned')) return () => {};
    const panel = approval.lastElementChild;
    // The page of the call of an app says that there is more below, above the parts of the call.
    const notice = approval.querySelector('.call-length');
    const parts = [];
    for (let part = notice?.nextElementSibling; part?.matches('.field, .danger-note'); part = part.nextElementSibling) {
      parts.push(part);
    }
    const at = (node, edge) => node.getBoundingClientRect()[edge] + window.scrollY;
    const uncut = () => { for (const part of parts) part.style.marginTop = ''; };
    // The review of a rule says in the row of the chosen reach what that covers, which is read with
    // the warnings.
    const chosen = approval.querySelector('.reach [aria-current]');
    const warnings = () => [...approval.querySelectorAll(WARNINGS)].filter((warning) =>
      !warning.hidden && !warning.closest('details:not([open])'));
    let width = null;
    let fold = 0;
    const look = () => {
      // A phone also changes its height, while it scrolls: the page must not move then.
      // A call that its command left can have nothing to approve, and still a question to answer.
      if (window.innerWidth === width || !document.querySelector('#approve, #enable-rule, .split .caller-left')) return;
      width = window.innerWidth;
      approval.classList.remove('unpinned');
      uncut();
      const pinnedBelow = window.getComputedStyle(panel).bottom === '0px';
      fold = window.innerHeight - (pinnedBelow ? panel.getBoundingClientRect().height : 0);
      if (notice) {
        notice.hidden = true;
        notice.hidden = at(parts.at(-1), 'bottom') <= fold;
      }
      // A warning in the panel itself is in view with the buttons, unless the panel is too high.
      const isOut = (warning) => (panel.contains(warning)
        ? warning.getBoundingClientRect().bottom > window.innerHeight : at(warning, 'bottom') > fold);
      const hidden = Boolean(warnings().some(isOut)
        // Nor is there anything to decide on before the first line of the call.
        || (notice && at(parts[0].lastElementChild, 'top') + A_LINE > fold)
        // Nor before the whole of what the rule covers, and the start of the row after it.
        || (chosen && at(chosen, 'bottom') + A_LINE - at(warnings()[0] ?? chosen, 'top') > fold));
      approval.classList.toggle('unpinned', hidden);
      if (!notice) return;
      notice.querySelector('.at-end').hidden = !hidden;
      // A part of which the first line of the label or of the value would not be whole starts under
      // the panel.
      const cut = parts.find((part) => at(part, 'bottom') > fold);
      const seen = cut ? fold - at(cut, 'top') : 0;
      const whole = () => [...cut.children].slice(0, 2).every((node) => firstLineEnd(node) <= fold);
      if (!hidden && seen > 0 && !whole()) {
        cut.style.marginTop = `${parseFloat(window.getComputedStyle(cut).marginTop) + seen + 1}px`;
      }
    };
    /** Opens the review of a rule no further down than it takes to have all of the chosen row above the
     *  panel, below the warnings, with the start of the row after it. An unpinned one has nothing over
     *  the chosen row, so it goes down only for the start of the next row that is below the screen.
     *  Neither goes past the first warning. */
    const openAtChosen = () => {
      const isUnpinned = approval.classList.contains('unpinned');
      const shown = isUnpinned ? window.innerHeight : fold;
      let top = isUnpinned ? 0 : Math.max(0, at(chosen, 'bottom') - fold);
      const rows = [...approval.querySelectorAll('.reach .choice, .duration')];
      const next = rows.find((row) => at(row, 'bottom') > top + shown);
      if (next) top = Math.max(top, at(next, 'top') + A_LINE - shown);
      window.scrollTo(0, Math.min(top, at(warnings()[0] ?? chosen, 'top')));
    };
    look();
    // The browser goes to the anchor in the address by then.
    if (chosen) window.addEventListener('load', openAtChosen, { once: true });
    window.addEventListener('resize', look);
    return () => {
      approval.classList.remove('unpinned');
      uncut();
    };
  };

  /** Another page may have approved a different number. Keep the room the old line
   *  took so a shorter one cannot move a live button under a finger. */
  const endReleases = (area) => {
    for (const words of area.querySelectorAll('[data-ended-words]')) {
      const line = words.closest('h2, li, .field');
      const height = line.getBoundingClientRect().height;
      words.textContent = words.dataset.endedWords;
      delete words.dataset.endedWords;
      if (line.getBoundingClientRect().height < height) line.style.minHeight = `${height}px`;
    }
  };

  const setupApproval = () => {
    const approve = document.getElementById('approve');
    const deny = document.getElementById('deny');
    const approval = document.getElementById('approval');
    if (!deny || !approval) return;
    const pinAgain = keepWarningsInView(approval);
    const base = window.location.pathname.replace(/\/+$/, '');

    const duration = document.getElementById('grant-window');
    const presets = approval.querySelectorAll('button[data-window]');
    const setupRule = document.getElementById('set-up-rule');
    // Only the page of a permission for the next releases has a number of them.
    const releases = document.getElementById('release-count');
    const controls = [approve, deny, duration, setupRule, releases, ...presets];
    /** Has the first line of the request say the number in the field, unless that is no number of
     *  releases. */
    const sayReleases = () => {
      if (!releases?.checkValidity()) return;
      const count = releases.valueAsNumber;
      approval.querySelector('.release-words').textContent =
        count === 1 ? 'The next release' : `The next ${count} releases`;
    };
    releases?.addEventListener('input', sayReleases);
    // A browser may have filled in what the field held before, which is no input.
    sayReleases();
    if (duration) {
      wirePresets(presets, duration);
      duration.addEventListener('input', () => {
        const value = document.getElementById('window-value');
        if (value) value.textContent = duration.value.trim() || 'Choose duration';
      });
    }
    let expired = false;
    let timer;
    // Nothing is left to decide on this page.
    let over = false;
    // How the request ended without this page, once the server said so.
    let ended = null;
    // An answer of the owner is on its way: what it did comes before how the request ended.
    let deciding = false;
    let passkey = null;
    let follow = null;

    /** Leaves of the question what was asked, with `text` in place of the countdown. */
    const close = (text, approved) => {
      over = true;
      follow.stop();
      window.clearTimeout(timer);
      const status = el('p', 'receipt-status', text);
      status.tabIndex = -1;
      approval.querySelector('.expiry').replaceWith(status);
      const prompts = approval.querySelectorAll('.prompt');
      prompts[0].textContent = 'Request for ';
      prompts[1]?.remove();
      // There is nothing left to choose, or to say of denying. What was not approved grants
      // nothing, so it leaves nothing out; the chip stays, as it describes the list below it.
      approval.querySelector('.choice-links')?.remove();
      approval.querySelector('.already-held')?.remove();
      approval.querySelector('.no-once')?.remove();
      if (!approved) approval.querySelector('.left-out')?.remove();
      // What approving would allow, or change for an app: that is settled now.
      approval.querySelector('.receipt-row')?.remove();
      approval.querySelector('.app-standing')?.remove();
      approval.querySelector('.call-length')?.remove();
      // The first line keeps the number: the one approved here, or else the one asked for.
      if (releases && !approved) {
        releases.value = releases.defaultValue;
        sayReleases();
      }
      releases?.closest('.release-number').remove();
      return status;
    };

    /** Says how the request ended, where the buttons were. What it asked for stays as it is. */
    const showEnded = () => {
      passkey?.abort();
      const panel = approval.lastElementChild;
      const focused = panel.contains(document.activeElement);
      close(ended.title, false);
      endReleases(approval);
      document.title = document.title.replace('Approve access', 'Request ended');
      for (const gone of panel.querySelectorAll('.caller-left, .btns, .duration, #grant-window, #set-up-rule, #no-rule')) {
        gone.remove();
      }
      const result = document.getElementById('result');
      result.className = 'result';
      result.textContent = ended.text;
      const back = el('a', 'btn ghost', 'Back to requests');
      back.href = '/pending';
      // A tap meant for a button that was here must not leave the page.
      back.inert = true;
      window.setTimeout(() => { back.inert = false; }, CARD_ARM_MS);
      result.after(back);
      if (!focused) return;
      result.tabIndex = -1;
      result.focus({ preventScroll: true });
    };

    /** Says why an answer of the owner did nothing. */
    const refused = (error) => {
      deciding = false;
      if (over) return;
      if (ended) {
        showEnded();
        return;
      }
      show(error.message, false);
      busy(controls, expired);
      // The request may be what ended.
      if (error.status) follow.now();
    };

    const complete = (done, approved) => {
      if (!done.message) throw new Error('Decision unknown. Check Access before retrying.');
      const status = close(done.message, approved);

      const panel = approval.lastElementChild;
      // A call of `warden launch` has its details in the other column, where they stay.
      const details = panel.querySelector('.disclosure');
      if (details) details.open = false;
      const actions = el('div', 'actions');
      const link = (href, label, style) => {
        const anchor = el('a', 'btn ' + style, label);
        anchor.href = href;
        actions.append(anchor);
      };
      panel.replaceChildren();
      pinAgain();
      if (approved) {
        if (Number.isSafeInteger(done.not_after)) {
          const end = new Date(done.not_after * 1000);
          panel.append(el('p', 'receipt-row', 'Grant expiry', el('strong', '',
            end.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }))));
        }
        // A trusted app gets no grant, and there can be no rule for one.
        if (Number.isSafeInteger(done.trusted_until)) {
          const end = new Date(done.trusted_until * 1000);
          panel.append(el('p', 'receipt-row', 'Trusted until', el('strong', '',
            end.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }))));
        // A permission asked for ahead gives no grant: approving it saved a rule with this end.
        } else if (Number.isSafeInteger(done.rule_ends)) {
          const end = new Date(done.rule_ends * 1000);
          panel.append(el('p', 'receipt-row', 'Rule added until', el('strong', '',
            end.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }))));
        } else {
          panel.append(el('p', 'receipt-row', 'Automatic approval', el('strong', '', 'No rule added')));
        }
        if (approval.dataset.single) link('/history', 'View history', 'approve');
        else link('/grants', 'View access', 'approve');
      }
      link('/pending', 'Back to requests', approved ? 'ghost' : 'approve');
      if (details) panel.append(details);
      panel.append(actions);
      panel.scrollTop = 0;
      status.focus();
      window.scrollTo(0, 0);
    };

    setupRule?.addEventListener('click', () => {
      const params = new URLSearchParams({ window: duration.value.trim() });
      // The review of a rule for a launcher's calls is of one reach, and leads to the others.
      if (setupRule.dataset.reach) params.set('reach', setupRule.dataset.reach);
      window.location.assign(`${base}/automatic?${params}`);
    });

    approve?.addEventListener('click', async () => {
      // Looked at before the controls are off: a browser does not check a disabled field.
      if (releases && !releases.checkValidity()) {
        show('Enter a number of releases from 1 to 20.', false);
        releases.focus();
        return;
      }
      busy(controls, true);
      try {
        const chosen = duration.value.trim();
        if (!chosen) throw new Error('Enter how long to grant access for.');
        deciding = true;
        // The digest of the destination shown on this page: the server refuses
        // to approve if the policy of the target or secret changed since.
        const begun = await post(`${base}/begin`, {
          window: chosen,
          releases: releases ? releases.valueAsNumber : undefined,
          target: approval.dataset.target,
          // What this page shows of the request; left out when that is all of it.
          keep: approval.dataset.keep && JSON.parse(approval.dataset.keep),
        });
        deciding = false;
        if (ended) {
          showEnded();
          return;
        }
        show('Confirm with your passkey…', true);
        passkey = new AbortController();
        const credential = await getAssertion(begun.options, passkey.signal);
        // A browser that does not take the question back answers it all the same.
        if (over) return;
        deciding = true;
        const done = await post(`${base}/finish`, { ceremony: begun.ceremony, credential });
        complete(done, true);
      } catch (error) {
        refused(error);
      }
    });

    deny.addEventListener('click', async () => {
      busy(controls, true);
      deciding = true;
      try {
        const done = await post(`${base}/deny`, {});
        complete(done, false);
      } catch (error) {
        refused(error);
      }
    });

    // Asks only whether the request ended. What it asks for never changes on an open page, and if its
    // command stops waiting, the server refuses the answer and says to load the page again.
    const { request } = approval.dataset;
    follow = pollEvery(() => `/pending/live?shown=${request}`, (data) => {
      if (over) return;
      ended = (data.ended || []).find((one) => one.id === request) || null;
      if (ended && !deciding) showEnded();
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
    // These pages load again after a removal, and then say what was done.
    const reloads = ['/grants', '/apps'].includes(window.location.pathname);
    if (reloads) {
      const notice = sessionStorage.getItem('warden-rule-stop');
      if (notice) {
        sessionStorage.removeItem('warden-rule-stop');
        show(notice, true);
      }
    }
    const enable = document.getElementById('enable-rule');
    // The review of a rule for a launcher's calls has pinned buttons, as the page of a request.
    const ofCall = document.querySelector('main.of-call');
    if (ofCall) keepWarningsInView(ofCall);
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
        const dialogs = button.closest('.rule-card, .grant').querySelectorAll('dialog');
        const dialog = [...dialogs].find((each) => each.dataset.rule === button.dataset.removeRule);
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
          const card = button.closest('.rule-card, .grant');
          if (reloads) {
            sessionStorage.setItem('warden-rule-stop', result.message);
            window.location.reload();
          } else if (card && /\/(delete|revoke)$/.test(button.dataset.stopRule)) card.remove();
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
    // The one of a pass opens a dialog that asks first.
    for (const button of document.querySelectorAll('button.revoke:not([data-remove-rule])')) {
      const { grant, request } = button.dataset;
      const what = grant ? `/grants/${encodeURIComponent(grant)}` : `/requests/${encodeURIComponent(request)}`;
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          const done = await post(`${what}/revoke`, {});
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

  /** Polls the path that `path` gives while the page is visible, with one request at a
   *  time, and hands each answer to `apply`. A 401 or 403 stops it, and so does calling the
   *  `stop` it returns; `now` polls at once. Offline or a bad answer keeps what is shown and
   *  tries again.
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
        const response = await fetch(path(), {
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
    return {
      stop: () => {
        stopped = true;
      },
      now: poll,
    };
  };

  // --- pending page -------------------------------------------------------------
  // Polling only reads which requests are waiting; it changes nothing, and no token
  // is replaced except by the owner pressing Approve…. The markup always comes from
  // the server.
  //
  // A refresh must never change what a tap lands on. So a request that ends stays
  // where it is, says how it ended over its buttons, which are disabled, and goes only
  // while the page is hidden or, one poll later at the soonest, when no card with live
  // buttons is left. New cards go at the end,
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
    /** The line of the request `id` on the card of its set. */
    const lineOf = (card, id) => card.querySelector(`[data-member="${CSS.escape(id)}"]`);

    /** Disables the buttons of `card`, or enables those that still do something: one of a set
     *  that ended cannot be opened alone. */
    const hold = (card, on) => {
      busy(buttons(card), on);
      for (const opener of openers(card)) {
        opener.disabled = on || lineOf(card, opener.dataset.open).classList.contains('over');
      }
    };

    /** Strikes through the line of the request `id`, which ended without the rest of its set. */
    const endMember = (card, id) => {
      const line = lineOf(card, id);
      if (line.classList.contains('over')) return;
      line.classList.add('over');
      endReleases(line);
      const details = card.querySelector(`[data-details-for="${CSS.escape(id)}"]`);
      if (details) endReleases(details);
      busy(openers(card).filter((opener) => opener.dataset.open === id), true);
    };

    /** Marks `card` as over, in place: nothing about its size changes. */
    const endCard = (card, word) => {
      card.classList.add('ended');
      hold(card, true);
      const remaining = card.querySelector('.remaining');
      if (remaining) remaining.textContent = `(${word})`;
    };

    const finish = (card, word) => {
      over.add(card.dataset.request);
      delete card.dataset.byClock;
      endReleases(card);
      endCard(card, word);
    };

    /** Says how `card`'s request ended, in place of its buttons. */
    const tell = (card, { text }) => {
      card.dataset.told = 'yes';
      card.querySelector('.why').textContent = text;
    };

    /** Whether the empty state can take over: no button is live, and no card says how its
     *  request ended. That stays for the owner to read until the page is hidden or left. */
    const bare = () => !cards().some((card) => live(card) || card.querySelector('.why').textContent);

    const setRemaining = (card, seconds) => {
      deadlines.set(card, Date.now() + seconds * 1000);
    };

    /** Keeps `card`'s buttons from taking a tap for a moment. */
    const arm = (card) => {
      if (!live(card) || card.dataset.acting) return;
      armedUntil.set(card, Date.now() + CARD_ARM_MS);
      hold(card, true);
      window.setTimeout(() => {
        if (live(card) && !card.dataset.acting && Date.now() >= armedUntil.get(card)) {
          hold(card, false);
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
          if (shown.dataset.pending === 'list' && bare()) swapMain(shown, fresh);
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

    /** Brings in the server's empty state after the owner's own denial of the last request.
     *  A card that is still to say how it ended waits for the next poll. */
    const settle = () => {
      if (bare() && cards().every((card) => card.dataset.told)) refresh().catch(() => reportLive('failing'));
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
      const { request } = card.dataset;
      /** Does `action`. `gone` marks what it was for, if that turns out to wait no longer. */
      const act = (action, gone = () => finish(card, 'ended')) => async () => {
        card.dataset.acting = 'yes';
        hold(card, true);
        try {
          await action();
        } catch (error) {
          say(error.message, false);
          // 404: decided, expired, cancelled or unknown by now.
          if (error.status === 404) gone();
          if (live(card)) hold(card, false);
        } finally {
          delete card.dataset.acting;
        }
        settle();
      };
      // The decision is made on the page that opens.
      if (approve) approve.addEventListener('click', act(() => openRequest(request)));
      for (const opener of openers(card)) {
        const id = opener.dataset.open;
        // Hidden in the markup, as it does nothing without this script.
        opener.hidden = false;
        opener.addEventListener('click', act(() => openRequest(id), () => endMember(card, id)));
      }
      deny.addEventListener('click', act(async () => {
        const denied = await post(`/pending/${encodeURIComponent(request)}/deny`, {});
        // Anything more than this says something is wrong: it stays.
        say(denied.message, true, denied.message === 'Denied.');
        finish(card, 'denied');
        card.dataset.told = 'yes';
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
      const requests = data.requests || [];
      // By the id of a set, and of each of its requests: one that cannot be read has its own card.
      const waiting = new Map(requests.flatMap((r) => [r.id, ...(r.members || [])].map((id) => [id, r.remaining])));
      const why = new Map((data.ended || []).map((how) => [how.id, how]));
      for (const card of cards()) {
        const id = card.dataset.request;
        if (!waiting.has(id)) {
          if (!over.has(id)) finish(card, card.dataset.byClock ? 'expired' : 'ended');
          // A denial on its way says itself what it did.
          if (why.has(id) && !card.dataset.told && !card.dataset.acting) tell(card, why.get(id));
        } else if (!over.has(id)) {
          // No time left is given for an expiry that the server cannot read either.
          if (data.clock_wrong || waiting.get(id) === null) deadlines.delete(card);
          else setRemaining(card, waiting.get(id));
          if (card.dataset.byClock) {
            delete card.dataset.byClock;
            card.classList.remove('ended');
            hold(card, false);
          }
          for (const line of card.querySelectorAll('[data-member]')) {
            if (!waiting.has(line.dataset.member)) endMember(card, line.dataset.member);
          }
        }
      }
      tick();
      const onPage = new Set(cards().map((card) => card.dataset.request));
      const added = requests.some((r) => [r.id, ...(r.members || [])].every((id) => !onPage.has(id) && !over.has(id)));
      const shown = document.querySelector('main[data-pending]');
      const emptied = shown && shown.dataset.pending === 'list' && bare();
      const turned = shown && Boolean(data.clock_wrong) !== (shown.dataset.clock === 'wrong');
      // A failure here reaches the poller, which reports it.
      if (added || emptied || turned) await refresh();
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
    const untold = () => cards().filter((card) => !card.dataset.told).map((card) => card.dataset.request);
    pollEvery(() => `/pending/live?shown=${untold().join(',')}`, apply, reportLive);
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

  /** Says how far an approved call is, in the words of the server. */
  const renderCall = (area, call) => {
    const said = area.querySelector('p');
    if (said.textContent === call.state) return;
    said.textContent = call.state;
    said.className = call.running ? 'live' : 'detail';
  };

  /** The live areas of the cards that a poll can end, and the grant or request of each. */
  const FOLLOWED = '.live-area:is([data-grant], [data-request])';
  const followedId = (area) => area.dataset.grant || area.dataset.request;

  /** Session storage key: the grants and calls a reload was last made to show. */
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

  /** Whether to reload to show the grants and calls `ids`, which have no card: once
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
      const byId = new Map([
        ...(data.operations || []).map((call) => [call.request, call]),
        ...(data.grants || []).map((live) => [live.grant_id, live]),
      ]);
      const ended = [];
      for (const area of document.querySelectorAll(FOLLOWED)) {
        const live = byId.get(followedId(area));
        if (!live) {
          // Revoked or expired: never show its last activity as live.
          ended.push(area.closest('section.grant'));
          continue;
        }
        if (area.dataset.request) {
          renderCall(area, live);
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
      if (ended.length && !document.querySelector(FOLLOWED)) {
        stop();
        window.location.reload();
        return;
      }
      // A grant or call approved since the page loaded: reload to show its card,
      // but never under a revoke in progress (that one reloads itself).
      const onPage = new Set([...document.querySelectorAll(FOLLOWED)].map(followedId));
      const added = [...byId.keys()].filter((id) => !onPage.has(id));
      if (added.length && !document.querySelector('button.revoke:disabled') && reloadOnceFor(added)) {
        stop();
        window.location.reload();
      }
    };

    ({ stop } = pollEvery(() => '/grants/live', apply));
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

  // For the scripts of single pages that are served after this one.
  window.wardenParts = Object.freeze({
    CARD_ARM_MS, busy, el, endReleases, getAssertion, openRequest, openers, pollEvery, post, show, wirePresets,
  });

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
