// Browser side of the approval pages. It runs passkey ceremonies and carries the results to the
// broker. It holds no secret: every challenge comes from the signer, and every signature is
// checked there.
(() => {
  'use strict';

  const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const toB64 = (buf) => {
    let s = '';
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s);
  };

  let busy = false;
  let lastTouch = 0;
  ['pointerdown', 'keydown', 'input'].forEach((e) => document.addEventListener(e, () => { lastTouch = Date.now(); }, true));

  async function post(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      location.href = '/signin?next=' + encodeURIComponent(location.pathname + location.search) + location.hash;
      throw new Error('Your sign-in has ended.');
    }
    if (!res.ok) throw new Error(data.error || res.statusText);
    return data;
  }

  function explain(err) {
    if (err && err.name === 'NotAllowedError') return 'The passkey prompt was cancelled or timed out.';
    if (err && err.name === 'SecurityError') return 'Passkeys do not work on this address. Open the page at the broker\'s configured name.';
    return (err && err.message) || 'Something went wrong.';
  }

  // Ask the passkey to sign a challenge the signer issued. An action that needs it also has the
  // passkey derive its own secret for one SSH key, which only it can produce and which stays in
  // this page: to open its copy of the broker's half (unlock.salt), and to tell the broker the
  // public half of the key it derives (salt). A sign-in never asks.
  async function sign(ch) {
    // An action's challenge must be the hash of what it says it is for, and a password goes
    // only to the recipient that text names.
    if (!ch.signin) await SKBox.checkChallenge(ch.challenge, ch.nonce, ch.intent, ch.unlock);
    const publicKey = {
      challenge: fromB64url(ch.challenge),
      rpId: ch.rp_id,
      userVerification: 'required',
      timeout: 110000,
    };
    const enc = new TextEncoder();
    const first = ch.unlock ? ch.unlock.salt : ch.salt;
    const second = ch.unlock && ch.salt && ch.salt !== ch.unlock.salt ? ch.salt : '';
    if (first) {
      const ev = { first: enc.encode(first) };
      if (second) ev.second = enc.encode(second);
      publicKey.extensions = { prf: { eval: ev } };
    }
    // Only the passkeys that hold this key's password are offered.
    if (ch.unlock) publicKey.allowCredentials = Object.keys(ch.unlock.wrapped).map((id) => ({ type: 'public-key', id: SKBox.fromB64(id) }));
    const cred = await navigator.credentials.get({ publicKey });
    const r = cred.response;
    const ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
    const res = (ext.prf && ext.prf.results) || {};
    const secrets = {};
    if (first && res.first) secrets[first] = new Uint8Array(res.first);
    if (second && res.second) secrets[second] = new Uint8Array(res.second);
    return {
      id: toB64(cred.rawId),
      secret: first && secrets[first] ? secrets[first] : null,
      boxSecret: ch.salt && secrets[ch.salt] ? secrets[ch.salt] : null,
      assertion: {
        credential_id: toB64(cred.rawId),
        client_data_json: toB64(r.clientDataJSON),
        authenticator_data: toB64(r.authenticatorData),
        signature: toB64(r.signature),
      },
    };
  }

  // A key whose half the broker cannot open: open the copy locked to this passkey, here, and
  // lock it again for the Mac's agent, to the recipient the signed intent names. The broker
  // carries both boxes and can read neither. What is opened is the broker's half, useless
  // without the Mac's; for a key from before the split it is the whole password, this once.
  async function release(ch, signed) {
    const unlock = ch.unlock;
    const recipient = await SKBox.checkChallenge(ch.challenge, ch.nonce, ch.intent, unlock);
    const copy = unlock.wrapped[signed.id];
    if (!signed.secret || !copy) throw new Error('This passkey does not hold the password of this key. Use one that does.');
    const pair = await SKBox.keyFromSecret(signed.secret);
    const opened = await SKBox.open(pair, (unlock.half ? 'half\n' : 'wrap\n') + unlock.key, SKBox.fromB64(copy));
    const out = { sealed: toB64(await SKBox.seal(SKBox.fromB64(recipient), 'unlock\n' + unlock.key + '\n' + recipient, opened)) };
    opened.fill(0);
    return out;
  }

  function say(el, text, isError) {
    if (!el) return;
    el.textContent = text;
    el.classList.toggle('error', !!isError);
  }

  async function run(button, statusEl, work) {
    if (busy) return;
    if (!window.PublicKeyCredential) {
      say(statusEl, 'This browser does not support passkeys.', true);
      return;
    }
    busy = true;
    button.disabled = true;
    // The button itself shows that something is under way; the style sheet turns it.
    button.classList.add('busy');
    say(statusEl, 'Waiting for your passkey…', false);
    try {
      await work();
    } catch (err) {
      say(statusEl, explain(err), true);
      button.disabled = false;
    } finally {
      busy = false;
      // Left turning when the page is about to change, so nothing flickers back.
      if (!button.disabled) button.classList.remove('busy');
    }
  }

  // A line shown once at the top of the next page, so an action has a visible result.
  function flashNext(text) {
    try { sessionStorage.setItem('flash', text); } catch (e) { /* private mode */ }
  }
  (() => {
    let text = '';
    try { text = sessionStorage.getItem('flash') || ''; sessionStorage.removeItem('flash'); } catch (e) { /* private mode */ }
    const el = document.getElementById('flash');
    if (!text || !el) return;
    el.textContent = text;
    el.hidden = false;
    setTimeout(() => { el.hidden = true; }, 8000);
  })();

  // ---- sign in ----
  const signin = document.getElementById('signin');
  if (signin) {
    const status = signin.parentElement.querySelector('.status');
    signin.addEventListener('click', () => run(signin, status, async () => {
      const ch = await post('/ui/signin/begin');
      const signed = await sign({ challenge: ch.challenge, rp_id: ch.rp_id, signin: true });
      await post('/ui/signin/finish', { challenge_id: ch.challenge_id, assertion: signed.assertion });
      // A link to one request (#r-ID, as the iPhone app opens) still points at it after the sign-in.
      // Only a place on this site: the address is resolved as a browser does, which drops a tab
      // or a newline, and its origin must be this one.
      let to = '/';
      try {
        const next = new URL(signin.dataset.next || '/', location.origin);
        if (next.origin === location.origin) to = next.pathname + next.search;
      } catch (e) { /* a next that is no address: home */ }
      location.href = to + location.hash;
    }));
  }

  const signout = document.getElementById('signout');
  if (signout) {
    signout.addEventListener('click', async () => {
      await post('/ui/signout').catch(() => {});
      location.href = '/signin';
    });
  }

  // ---- enrol a new passkey ----
  const enrol = document.getElementById('enrol');
  if (enrol) {
    const box = document.getElementById('enrol-box');
    const status = box.querySelector('.status');
    enrol.addEventListener('click', () => run(enrol, status, async () => {
      const token = box.dataset.token;
      const ch = await post('/ui/enrol/begin', { enrol_token: token });
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: fromB64url(ch.challenge),
          rp: { id: ch.rp_id, name: 'SecondKey' },
          user: { id: fromB64url(ch.user_id), name: ch.user_name, displayName: ch.user_name },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
          attestation: 'none',
          timeout: 110000,
          // Asks for a passkey that can also derive a secret, which it needs to hold the broker's
          // half of a key's password. A passkey made without it cannot be given it later.
          extensions: { prf: {} },
        },
      });
      const done = await post('/ui/enrol/finish', {
        enrol_token: token,
        challenge_id: ch.challenge_id,
        attestation: {
          client_data_json: toB64(cred.response.clientDataJSON),
          attestation_object: toB64(cred.response.attestationObject),
        },
      });
      say(status, '', false);
      enrol.hidden = true;
      // A link the approver signed for needs no confirmation on the console.
      const which = done.enrolled ? 'enrol-ready' : 'enrol-done';
      document.getElementById(done.enrolled ? 'enrol-ready-who' : 'enrol-who').textContent = done.approver;
      document.getElementById(done.enrolled ? 'enrol-ready-code' : 'enrol-code').textContent = done.fingerprint;
      document.getElementById(which).hidden = false;
    }));
  }

  // ---- durations are a row of buttons; one is on ----
  document.querySelectorAll('.chips').forEach((group) => {
    group.addEventListener('click', (e) => {
      const chip = e.target.closest('.chip');
      if (!chip) return;
      group.querySelectorAll('.chip').forEach((c) => {
        c.classList.toggle('on', c === chip);
        c.setAttribute('aria-checked', c === chip ? 'true' : 'false');
      });
    });
  });

  const done = {
    approve: 'Approved.',
    deny: 'Denied.',
    revoke: 'Ended. The agent machine forgets within seconds.',
    confirm_key: 'Key confirmed. It can now be unlocked.',
    add_hosts: 'Servers added.',
    remove_host: 'Server removed.',
    rename_passkey: 'Passkey renamed.',
    remove_passkey: 'Passkey removed.',
    dismiss_finding: 'Dismissed. It stays in the audit log.',
    seal_key: 'Done. The broker now holds its half of the password only as copies it cannot open.',
    hold_key: 'Noted. This passkey gets its copy at the key\'s next unlock.',
    add_push: 'Notifications are on for this phone.',
    remove_push: 'That device no longer gets notifications.',
    remove_key: 'Key removed.',
    allow_touch_id: 'Allowed. The Mac checks this signature too, and then asks with Touch ID.',
    remove_touch_id: 'Touch ID no longer approves for that Mac.',
    allow_phone: 'Allowed. The Mac accepts the phone once you say so there, at the Mac.',
    remove_phone: 'Face ID on that phone no longer approves.',
  };

  // ---- notifications on the home-screen app (Web Push) ----
  // On an iPhone a website can notify only once it is on the Home Screen and opened from there.
  const installed = () => navigator.standalone === true || window.matchMedia('(display-mode: standalone)').matches;
  const canPush = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  const pushCard = document.querySelector('[data-push-key]');
  if (pushCard) {
    const show = (sel) => { pushCard.querySelector(sel).hidden = false; };
    const apple = /iPhone|iPad/.test(navigator.userAgent);
    if (apple && !installed()) show('[data-push-install]');
    else if (!canPush() || !pushCard.dataset.pushKey) show('[data-push-none]');
    else show('[data-push-here]');
  }

  const sameBytes = (a, b) => {
    const x = new Uint8Array(a || []);
    return x.length === b.length && x.every((v, i) => v === b[i]);
  };

  // subscribePush asks for permission and a subscription for this site's key. It must be the
  // first thing a tap does: iOS shows the question only in answer to a tap.
  async function subscribePush(key) {
    const permission = await Notification.requestPermission();
    if (permission !== 'granted') {
      throw new Error('Notifications are not allowed. Allow them for SecondKey in Settings, Notifications, then try again.');
    }
    const reg = await navigator.serviceWorker.register('/sw.js', { scope: '/' });
    await navigator.serviceWorker.ready;
    const want = fromB64url(key);
    let sub = await reg.pushManager.getSubscription();
    if (sub && !sameBytes(sub.options.applicationServerKey, want)) {
      await sub.unsubscribe();
      sub = null;
    }
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: want });
    return JSON.stringify(sub.toJSON());
  }

  // A test notification to one device. It changes nothing, so it needs no passkey.
  document.querySelectorAll('[data-push-test]').forEach((button) => {
    const status = button.closest('[data-card]').querySelector('.status');
    button.addEventListener('click', async () => {
      button.disabled = true;
      say(status, 'Sending a test. It should appear within a few seconds…', false);
      try {
        const res = await post('/ui/push/test', { id: button.dataset.pushTest });
        const r = (res.sent || [])[0] || {};
        if (r.shown) say(status, 'The device showed the test. Notifications work.', false);
        else if (r.accepted) say(status, 'The push service took the test, but the device did not say it showed it. If nothing appeared on this phone: tap Stop with passkey, then turn notifications on again.', true);
        else say(status, r.error || 'The test could not be sent.', true);
      } catch (err) {
        say(status, err.message, true);
      }
      button.disabled = false;
    });
  });

  // ---- every change is one passkey signature ----
  document.querySelectorAll('[data-act]').forEach((button) => {
    const card = button.closest('[data-card]');
    const status = card.querySelector('.status');
    button.addEventListener('click', () => run(button, status, async () => {
      const action = button.dataset.act;
      const req = { action, id: button.dataset.id || card.dataset.id || '' };
      const chip = card.querySelector('.chips .chip.on');
      if (chip && (action === 'approve' || action === 'open')) req.duration = chip.dataset.value;
      const note = card.querySelector('input[name="note"]');
      let flash = done[action] || 'Done.';
      // A key unlock may be for fewer servers than all: the ones left ticked.
      const picks = Array.from(card.querySelectorAll('input[name="only"]'));
      if (picks.length && (action === 'approve' || (action === 'open' && card.dataset.key))) {
        const kept = picks.filter((i) => i.checked).map((i) => i.value);
        if (kept.length === 0) throw new Error('Leave at least one server ticked.');
        if (kept.length < picks.length) req.hosts = kept;
      }
      if (action === 'open' && card.dataset.key) {
        req.key = card.dataset.key;
        req.note = note ? note.value.trim() : '';
        flash = 'Unlocked. The agent machine picks it up within seconds.';
      } else if (action === 'open') {
        req.agent = card.dataset.agent;
        req.user = card.dataset.user;
        req.hosts = Array.from(card.querySelectorAll('input[name="host"]:checked')).map((i) => i.value);
        req.note = note ? note.value.trim() : '';
        if (req.hosts.length === 0) throw new Error('Pick at least one server.');
        flash = 'Opened.';
      } else if (action === 'add_hosts') {
        req.key = card.querySelector('[name="key"]').value;
        req.text = card.querySelector('textarea[name="hosts"]').value;
        if (!req.text.trim()) throw new Error('Write at least one server.');
      } else if (action === 'remove_host') {
        req.key = button.dataset.key;
      } else if (action === 'rename_passkey') {
        req.name = card.querySelector('input[name="name"]').value.trim();
      } else if (action === 'add_push') {
        // Two taps: the first allows notifications (iOS asks only in answer to a tap), the
        // second signs for this device with the passkey.
        if (!button.dataset.sub) {
          button.dataset.sub = await subscribePush(card.dataset.pushKey);
          button.textContent = 'Confirm with passkey';
          button.disabled = false;
          say(status, 'Notifications are allowed. Confirm with your passkey to send them to this phone.', false);
          return;
        }
        req.text = button.dataset.sub;
      } else if (action === 'confirm_key') {
        // The code the person compared: the signer refuses if the key was replaced since.
        req.code = button.dataset.code;
        // Who keeps the other half is signed with the confirmation.
        const keep = card.querySelector('input[name="keep"]:checked');
        if (keep) req.keep = keep.value;
        if (req.keep === 'passkeys') flash = 'Key confirmed. Its other half is now kept only with your passkeys.';
      } else if (action === 'allow_touch_id' || action === 'remove_touch_id' || action === 'allow_phone' || action === 'remove_phone') {
        // The code the person compared: the signer refuses if the key has changed since.
        req.code = button.dataset.code;
      } else if (action === 'add_passkey') {
        req.code = card.querySelector('input[name="code"]').value.trim();
        if (!req.code) throw new Error('Type the code the Mac gave you.');
      }
      const ch = await post('/ui/act/begin', req);
      const signed = await sign(ch);
      const fin = { challenge_id: ch.challenge_id, assertion: signed.assertion };
      if (ch.salt && signed.boxSecret) fin.box = toB64((await SKBox.keyFromSecret(signed.boxSecret)).pub);
      if (ch.salt && !signed.boxSecret && (action === 'seal_key' || action === 'hold_key')) {
        throw new Error('This passkey cannot hold a password: it did not derive a secret. Add a new passkey on the Passkeys page.');
      }
      if (ch.salt && !signed.boxSecret && action === 'confirm_key') {
        throw new Error('This passkey cannot hold a password: it did not derive a secret. Nothing was changed. Choose the broker, or add a new passkey on the Passkeys page.');
      }
      if (ch.unlock) Object.assign(fin, await release(ch, signed));
      const out = await post('/ui/act/finish', fin);
      if (action === 'add_passkey' && out.enrol_token) {
        location.href = '/passkeys/add/' + encodeURIComponent(out.enrol_token);
        return;
      }
      flashNext(flash);
      location.href = location.pathname;
    }));
  });

  // ---- servers: search, and ask the agent machine to check ----
  const search = document.getElementById('host-search');
  if (search) {
    search.addEventListener('input', () => {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      document.querySelectorAll('[data-row]').forEach((row) => {
        const hit = !q || row.dataset.text.toLowerCase().includes(q);
        row.hidden = !hit;
        if (hit) shown += 1;
      });
      document.getElementById('host-none').hidden = shown !== 0;
    });
  }
  const check = document.getElementById('host-check');
  if (check) {
    check.addEventListener('click', async () => {
      check.disabled = true;
      check.textContent = 'Checking…';
      const status = document.getElementById('host-status');
      try {
        await post('/ui/hosts/check');
        say(status, 'Asked the agent machine. Results appear here as they come in.', false);
      } catch (err) {
        say(status, explain(err), true);
        check.disabled = false;
        check.textContent = 'Check now';
      }
    });
  }

  // ---- activity filters ----
  document.querySelectorAll('[data-filter]').forEach((sel) => {
    sel.addEventListener('change', () => {
      const params = new URLSearchParams();
      document.querySelectorAll('[data-filter]').forEach((s) => { if (s.value) params.set(s.dataset.filter, s.value); });
      const q = params.toString();
      location.href = '/activity' + (q ? '?' + q : '');
    });
  });

  // ---- the bar at the top gets a line under it once the page has moved beneath ----
  const scrolled = () => document.body.classList.toggle('scrolled', window.scrollY > 4);
  window.addEventListener('scroll', scrolled, { passive: true });
  scrolled();

  // ---- a link names one card: a notification's a request (?r=ID), the iPhone app's a request
  // (#r-ID), the Mac app's a new key to confirm (#k-NAME). Bring it into view ----
  let focusId = document.body.dataset.focus ? 'r-' + document.body.dataset.focus : '';
  if (!focusId && /^#[rk]-/.test(location.hash)) {
    try { focusId = decodeURIComponent(location.hash.slice(1)); } catch (e) { focusId = ''; }
  }
  if (focusId) {
    const card = document.getElementById(focusId);
    if (card && card.matches('[data-card]')) {
      card.classList.add('focus');
      card.scrollIntoView({ block: 'center' });
    }
  }

  // ---- times: shown in the viewer's own zone; time left counts down ----
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  function relative(date) {
    const secs = Math.round((date - Date.now()) / 1000);
    const abs = Math.abs(secs);
    if (abs < 60) return rtf.format(secs, 'second');
    if (abs < 3600) return rtf.format(Math.round(secs / 60), 'minute');
    if (abs < 86400) return rtf.format(Math.round(secs / 3600), 'hour');
    return rtf.format(Math.round(secs / 86400), 'day');
  }
  function left(date) {
    const secs = Math.max(0, Math.round((date - Date.now()) / 1000));
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h >= 24) return Math.floor(h / 24) + ' d ' + (h % 24) + ' h';
    if (h > 0) return h + ' h ' + String(m).padStart(2, '0') + ' min';
    return m + ':' + String(s).padStart(2, '0');
  }
  let ended = false;
  function paintTimes() {
    document.querySelectorAll('time[datetime]').forEach((t) => {
      const d = new Date(t.getAttribute('datetime'));
      if (isNaN(d)) return;
      const full = d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
      if (t.hasAttribute('data-countdown')) {
        t.textContent = left(d);
        t.title = 'until ' + full;
        if (d <= Date.now()) ended = true;
      } else if (t.hasAttribute('data-rel')) {
        t.textContent = relative(d);
        t.title = full;
      } else {
        t.textContent = full;
      }
    });
    // Something on the page has run out: show what is true now.
    if (ended && !busy && !document.querySelector('details[data-fold][open]')) { ended = false; setTimeout(() => location.reload(), 1500); }
  }
  paintTimes();
  setInterval(paintTimes, 1000);

  // ---- a page with a state reloads itself when the state changes ----
  if (document.body.dataset.state !== undefined) {
    const page = document.body.dataset.page;
    setInterval(async () => {
      // Not while a passkey prompt is up, the tab is hidden, or the approver is mid-choice.
      if (busy || document.hidden || Date.now() - lastTouch < 12000) return;
      const active = document.activeElement;
      if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) return;
      // Nor while a form the approver opened is still open: a reload would shut it.
      if (document.querySelector('details[data-fold][open]')) return;
      try {
        const res = await fetch('/ui/state?page=' + encodeURIComponent(page), { credentials: 'same-origin' });
        // The sign-in brings the page back as it was: its query, and the card its link named.
        if (res.status === 401) { location.href = '/signin?next=' + encodeURIComponent(location.pathname + location.search) + location.hash; return; }
        if (!res.ok) return;
        const data = await res.json();
        if (data.state !== document.body.dataset.state) location.reload();
      } catch (e) { /* the broker may be restarting; try again next time */ }
    }, 4000);
  }

  // ---- the app on the Home Screen has no reload button: pull down to refresh ----
  const typing = () => {
    const a = document.activeElement;
    return a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName) && a.value;
  };
  if (installed()) {
    // The page itself comes down with the finger and the mark sits in the gap it leaves, so
    // nothing is ever drawn over the content. The page is moved here, not by the system's own
    // stretch, which is why the first move down is taken from it.
    const pull = document.createElement('div');
    pull.className = 'pull';
    pull.setAttribute('aria-hidden', 'true');
    document.body.appendChild(pull);
    const page = document.querySelector('main');
    const bar = document.querySelector('.top');
    const reach = 64;
    const most = 104;
    let startY = null;
    let by = 0;
    let pulling = false;
    const place = () => {
      page.style.transform = by ? 'translateY(' + by + 'px)' : '';
      pull.style.transform = 'translateY(' + (by / 2 - 13) + 'px)';
      pull.style.opacity = String(Math.max(0, Math.min(1, (by - 18) / 30)));
      pull.style.setProperty('--turn', (by * 4) + 'deg');
      pull.classList.toggle('ready', by >= reach);
    };
    const reset = () => {
      startY = null;
      pulling = false;
      by = 0;
      page.classList.remove('pulling');
      place();
    };
    document.addEventListener('touchstart', (e) => {
      if (busy || window.scrollY > 0 || e.touches.length !== 1 || e.target.closest('input, textarea, select')) { startY = null; return; }
      startY = e.touches[0].clientY;
    }, { passive: true });
    document.addEventListener('touchmove', (e) => {
      if (startY === null) return;
      const dy = e.touches[0].clientY - startY;
      if (!pulling) {
        // A move up, or a page already scrolled, is ordinary scrolling: leave it alone.
        if (dy <= 0 || window.scrollY > 0) { startY = null; return; }
        pulling = true;
        page.classList.add('pulling');
        pull.style.top = Math.round(bar ? bar.getBoundingClientRect().bottom : 0) + 'px';
      }
      if (e.cancelable) e.preventDefault();
      // Half the finger's way, and less the further it goes.
      by = Math.min(most, Math.max(0, dy) * 0.5);
      place();
    }, { passive: false });
    const let_go = () => {
      if (!pulling) { startY = null; return; }
      page.classList.remove('pulling');
      if (by >= reach && !busy) {
        // Held open with the mark turning until the new page is there.
        by = 52;
        place();
        pull.classList.add('go');
        location.reload();
        return;
      }
      reset();
    };
    document.addEventListener('touchend', let_go);
    document.addEventListener('touchcancel', reset);

    // Back after a while in the background: show what is true now, not what was.
    let hiddenAt = 0;
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        hiddenAt = Date.now();
        return;
      }
      if (hiddenAt && Date.now() - hiddenAt > 30000 && !busy && !typing()) location.reload();
    });
  }
})();
