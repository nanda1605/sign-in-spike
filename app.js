// Throwaway spike for task 1.6b: which Google sign-in methods work in an installed PWA on iOS and
// Android, whether a silent sign-in works after an app restart, and after the ~1 h token expiry.
// Tokens stay in memory. Only the email, expiry and outcome of each attempt are stored (the log).
'use strict';

const KEYS = { log: 'spike.log', clientId: 'spike.clientId', onLaunch: 'spike.onLaunch', pending: 'spike.pending', hint: 'spike.loginHint' };
const $ = (id) => document.getElementById(id);
let current = null; // {email, exp} of the last good token, this launch only

function platform() {
  const ua = navigator.userAgent;
  if (/iPhone|iPad|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)) return 'iOS';
  if (/Android/.test(ua)) return 'Android';
  return 'desktop';
}

function mode() {
  return matchMedia('(display-mode: standalone)').matches || navigator.standalone === true ? 'installed' : 'browser tab';
}

const clientId = () => $('clientId').value.trim();
const redirectUri = () => location.origin + location.pathname;
const randomId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');

function readLog() {
  try {
    return JSON.parse(localStorage.getItem(KEYS.log)) || [];
  } catch {
    return [];
  }
}

function record(method, outcome) {
  const entry = { at: new Date().toISOString(), method, platform: platform(), mode: mode(), ...outcome };
  localStorage.setItem(KEYS.log, JSON.stringify([entry, ...readLog()].slice(0, 100)));
  render();
}

function decodeClaims(jwt) {
  const part = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  const bytes = Uint8Array.from(atob(part + '='.repeat((4 - (part.length % 4)) % 4)), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

// Checks only what the spike needs; the server (task 1.4) does the real verification.
function onToken(method, idToken, expectedNonce) {
  let claims;
  try {
    claims = decodeClaims(idToken);
  } catch (err) {
    record(method, { ok: false, note: `token not readable: ${err.message}` });
    return;
  }
  const problems = [];
  if (claims.aud !== clientId()) problems.push('aud does not match the client ID');
  if (expectedNonce !== undefined && claims.nonce !== expectedNonce) problems.push('nonce mismatch');
  if (claims.exp * 1000 <= Date.now()) problems.push('already expired');
  if (claims.email) localStorage.setItem(KEYS.hint, claims.email);
  current = { email: claims.email, exp: claims.exp };
  record(method, { ok: problems.length === 0, email: claims.email, expiresAt: new Date(claims.exp * 1000).toISOString(), note: problems.join('; ') });
}

function needClientId() {
  if (clientId()) return false;
  record('setup', { ok: false, note: 'enter the OAuth client ID first' });
  return true;
}

// ---- A and B: Google Identity Services -------------------------------------------------------

function whenGis(fn) {
  if (window.google && google.accounts && google.accounts.id) return fn();
  let tries = 0;
  const timer = setInterval(() => {
    if (window.google && google.accounts && google.accounts.id) {
      clearInterval(timer);
      fn();
    } else if (++tries > 50) {
      clearInterval(timer);
      record('GIS', { ok: false, note: 'the Google script did not load within 10 s' });
    }
  }, 200);
}

// GIS keeps one configuration for the button and One Tap, so the last initialize() decides the
// callback. Credit each sign-in by Google's select_by instead: 'btn…' values come from a button tap.
function initGis(autoSelect, method) {
  google.accounts.id.initialize({
    client_id: clientId(),
    callback: (response) => {
      const how = response.select_by || 'unknown';
      onToken(`${how.startsWith('btn') ? 'A popup button' : method} (${how})`, response.credential);
    },
    ux_mode: 'popup',
    auto_select: autoSelect,
    cancel_on_tap_outside: false,
    itp_support: true,
    use_fedcm_for_prompt: true,
  });
}

function renderGisButton() {
  if (!clientId()) {
    $('gisButton').textContent = 'Enter the client ID to show the button.';
    return;
  }
  whenGis(() => {
    initGis(false, 'A popup button');
    $('gisButton').textContent = '';
    google.accounts.id.renderButton($('gisButton'), { type: 'standard', theme: 'outline', size: 'large', text: 'signin_with' });
  });
}

function gisSilent(trigger) {
  if (needClientId()) return;
  whenGis(() => {
    const method = `B silent One Tap${trigger ? `, ${trigger}` : ''}`;
    const before = current;
    let reported = false;
    initGis(true, method);
    try {
      google.accounts.id.prompt((n) => {
        // With FedCM most of these are no longer reported; log whatever the library gives.
        const reason = (n.isNotDisplayed && n.isNotDisplayed() && `not displayed: ${n.getNotDisplayedReason()}`) ||
          (n.isSkippedMoment && n.isSkippedMoment() && `skipped: ${n.getSkippedReason()}`) ||
          (n.isDismissedMoment && n.isDismissedMoment() && n.getDismissedReason() !== 'credential_returned' && `dismissed: ${n.getDismissedReason()}`);
        if (reason) {
          reported = true;
          record(method, { ok: false, note: reason });
        }
      });
    } catch (err) {
      record(method, { ok: false, note: `prompt failed: ${err.message}` });
      return;
    }
    setTimeout(() => {
      if (current === before && !reported) record(method, { ok: false, note: 'no token within 15 s' });
      renderGisButton(); // back to the non-auto-select setup for button A
    }, 15000);
  });
}

// ---- C: OpenID Connect implicit flow, a full-page redirect ----------------------------------

function redirectSignIn(silent, trigger) {
  if (needClientId()) return;
  const pending = { nonce: randomId(), state: randomId(), silent, trigger: trigger || '', mode: mode(), startedAt: Date.now() };
  localStorage.setItem(KEYS.pending, JSON.stringify(pending));
  const params = new URLSearchParams({
    client_id: clientId(),
    redirect_uri: redirectUri(),
    response_type: 'id_token',
    scope: 'openid email profile',
    nonce: pending.nonce,
    state: pending.state,
    prompt: silent ? 'none' : 'select_account',
  });
  const hint = localStorage.getItem(KEYS.hint);
  if (silent && hint) params.set('login_hint', hint);
  location.assign(`https://accounts.google.com/o/oauth2/v2/auth?${params}`);
}

// Google returns to redirect_uri with #id_token=… or #error=… in the fragment.
function handleRedirectReturn() {
  if (!location.hash.includes('id_token=') && !location.hash.includes('error=')) return false;
  const params = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, '', redirectUri()); // drop the token from the address bar
  let pending = null;
  try {
    pending = JSON.parse(localStorage.getItem(KEYS.pending));
  } catch {}
  localStorage.removeItem(KEYS.pending);

  const label = pending ? `C ${pending.silent ? 'silent ' : ''}redirect${pending.trigger ? `, ${pending.trigger}` : ''}` : 'C redirect';
  const took = pending ? `${Math.round((Date.now() - pending.startedAt) / 1000)} s` : '?';
  if (!pending) {
    record(label, { ok: false, note: 'came back without the saved state: storage differs from where the sign-in started' });
  } else if (params.get('state') !== pending.state) {
    record(label, { ok: false, note: 'state mismatch' });
  } else if (params.get('error')) {
    record(label, { ok: false, note: `${params.get('error')} after ${took} (started as ${pending.mode})` });
  } else {
    onToken(`${label} (started as ${pending.mode}, ${took})`, params.get('id_token'), pending.nonce);
  }
  return true;
}

// ---- UI ----------------------------------------------------------------------------------

function render() {
  if (current) {
    const minutes = Math.round((current.exp * 1000 - Date.now()) / 60000);
    $('current').textContent = `${current.email}, ${minutes > 0 ? `expires in ${minutes} min` : 'expired'}`;
  } else {
    $('current').textContent = 'none this launch';
  }
  $('log').replaceChildren(
    ...readLog().map((e) => {
      const tr = document.createElement('tr');
      const outcome = e.info ? e.note : `${e.ok ? `ok: ${e.email}, until ${new Date(e.expiresAt).toLocaleTimeString()}` : 'failed'}${e.note ? ` (${e.note})` : ''}`;
      const cells = [new Date(e.at).toLocaleString(), e.method, `${e.platform}, ${e.mode}`, outcome];
      for (const text of cells) {
        const td = document.createElement('td');
        td.textContent = text;
        tr.append(td);
      }
      if (!e.info) tr.lastChild.className = e.ok ? 'ok' : 'fail';
      return tr;
    }),
  );
}

function start() {
  $('platform').textContent = platform();
  $('mode').textContent = mode();
  $('redirectUri').textContent = redirectUri();
  $('clientId').value = localStorage.getItem(KEYS.clientId) || '';
  $('onLaunch').value = localStorage.getItem(KEYS.onLaunch) || 'none';

  $('clientId').addEventListener('change', () => {
    localStorage.setItem(KEYS.clientId, clientId());
    renderGisButton();
  });
  $('onLaunch').addEventListener('change', () => localStorage.setItem(KEYS.onLaunch, $('onLaunch').value));
  $('gisSilent').addEventListener('click', () => gisSilent(''));
  $('redirectInteractive').addEventListener('click', () => redirectSignIn(false));
  $('redirectSilent').addEventListener('click', () => redirectSignIn(true));
  $('copyLog').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(readLog(), null, 2));
      $('copyLog').textContent = 'Copied';
    } catch {
      $('copyLog').textContent = 'Copy failed';
    }
  });
  $('clearLog').addEventListener('click', () => {
    localStorage.removeItem(KEYS.log);
    render();
  });
  setInterval(render, 30000);

  const returned = handleRedirectReturn();
  renderGisButton();
  render();

  // Once per launch: a new session (empty sessionStorage) counts as a launch, which also stops a
  // redirect loop. The "app started" entry shows each restart, and whether the phone really
  // started a new session after a force-close; if it did not, the on-launch attempt does not run.
  if (!returned) {
    const newSession = !sessionStorage.getItem('spike.launched');
    sessionStorage.setItem('spike.launched', '1');
    const onLaunch = localStorage.getItem(KEYS.onLaunch) || 'none';
    const runs = newSession && onLaunch !== 'none';
    record('app started', {
      info: true,
      note: `${newSession ? 'new session' : 'same session'}; on launch: ${onLaunch}${onLaunch === 'none' ? '' : runs ? ', running' : ', not run (same session)'}`,
    });
    if (runs && onLaunch === 'gis-silent') gisSilent('on launch');
    if (runs && onLaunch === 'redirect-silent') redirectSignIn(true, 'on launch');
  }

  if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js').catch(() => {});
}

start();
