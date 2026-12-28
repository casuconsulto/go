'use strict';
const $ = (s) => document.querySelector(s);

function b64urlToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const raw = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0)).buffer;
}
function bufToB64url(buf) {
  let raw = '';
  for (const b of new Uint8Array(buf)) raw += String.fromCharCode(b);
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'content-type': 'application/json' },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('http ' + res.status));
  return data;
}

function copyRow(label, url) {
  const row = document.createElement('div');
  row.className = 'copy-row';
  const a = document.createElement('a');
  a.href = url; a.textContent = url; a.rel = 'noreferrer';
  const tag = document.createElement('span');
  tag.className = 'tag'; tag.textContent = label;
  const btn = document.createElement('button');
  btn.textContent = 'copy';
  btn.addEventListener('click', async () => {
    await navigator.clipboard.writeText(url);
    btn.textContent = 'copied ✓';
    setTimeout(() => { btn.textContent = 'copy'; }, 1500);
  });
  row.append(tag, a, btn);
  return row;
}

function showPane(name) {
  for (const p of ['login', 'new', 'links', 'settings']) {
    $('#pane-' + p).hidden = p !== name;
  }
  for (const t of document.querySelectorAll('.tab')) {
    t.setAttribute('aria-selected', String(t.dataset.pane === name));
  }
  if (name === 'links') loadLinks();
  if (name === 'settings') loadSettings();
}

for (const t of document.querySelectorAll('.tab')) {
  t.addEventListener('click', () => showPane(t.dataset.pane));
}

// --- login ---
$('#passcode-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/auth', {
      method: 'POST',
      body: JSON.stringify({ passcode: $('#passcode').value }),
    });
    location.href = '/';
  } catch (err) {
    $('#login-status').textContent = err.message;
  }
});

$('#passkey-login').addEventListener('click', async () => {
  try {
    const opts = await api('/api/auth/passkey', {
      method: 'POST', body: JSON.stringify({ action: 'login-options' }),
    });
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: b64urlToBuf(opts.challenge),
        rpId: opts.rpId,
        allowCredentials: [],
        userVerification: opts.userVerification,
        timeout: opts.timeout,
      },
    });
    await api('/api/auth/passkey', {
      method: 'POST',
      body: JSON.stringify({
        action: 'login',
        id: bufToB64url(cred.rawId),
        response: {
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          authenticatorData: bufToB64url(cred.response.authenticatorData),
          signature: bufToB64url(cred.response.signature),
        },
      }),
    });
    location.href = '/';
  } catch (err) {
    $('#login-status').textContent = err.message;
  }
});

// --- create ---
$('#create-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const expiry = $('#create-expiry').value;
  try {
    const link = await api('/api/links', {
      method: 'POST',
      body: JSON.stringify({
        url: $('#create-url').value.trim(),
        slug: $('#create-slug').value.trim(),
        expires_at: expiry ? Math.floor(new Date(expiry).getTime() / 1000) : 0,
      }),
    });
    const box = $('#created');
    box.replaceChildren(copyRow('id', link.id_url));
    if (link.slug_url) box.append(copyRow('slug', link.slug_url));
    box.hidden = false;
    $('#create-status').textContent = '';
    e.target.reset();
    $('#create-url').focus();
  } catch (err) {
    $('#create-status').textContent = err.message;
  }
});

// --- links ---
let searchTimer;
$('#search').addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadLinks, 200);
});

async function loadLinks() {
  try {
    const q = encodeURIComponent($('#search').value.trim());
    const { links } = await api('/api/links?q=' + q);
    const list = $('#link-list');
    list.replaceChildren();
    if (!links.length) {
      list.textContent = 'no links yet.';
      return;
    }
    for (const link of links) list.append(linkRow(link));
    $('#links-status').textContent = '';
  } catch (err) {
    $('#links-status').textContent = err.message;
  }
}

function linkRow(link) {
  const row = document.createElement('article');
  row.className = 'link-row' + (link.disabled ? ' off' : '');
  const head = document.createElement('div');
  head.className = 'link-head';
  const names = document.createElement('strong');
  names.textContent = link.slug ? `${link.slug} · ${link.code}` : link.code;
  const state = document.createElement('span');
  state.className = 'tag';
  const expired = link.expires_at && link.expires_at * 1000 < Date.now();
  state.textContent = link.disabled ? '■ off' : expired ? '■ expired' : '▶ live';
  const hits = document.createElement('span');
  hits.className = 'dim';
  hits.textContent = `${link.hits} hits` +
    (link.last_hit_at ? ` · last ${new Date(link.last_hit_at * 1000).toLocaleString()}` : '');
  head.append(names, state, hits);

  const dest = document.createElement('div');
  dest.className = 'dest dim';
  dest.textContent = link.url;

  const copies = document.createElement('div');
  copies.append(copyRow('id', link.id_url));
  if (link.slug_url) copies.append(copyRow('slug', link.slug_url));

  const actions = document.createElement('div');
  actions.className = 'actions';
  const toggle = document.createElement('button');
  toggle.textContent = link.disabled ? 'enable' : 'disable';
  toggle.addEventListener('click', async () => {
    await api('/api/links/' + link.code, {
      method: 'PATCH',
      body: JSON.stringify({ disabled: !link.disabled }),
    });
    loadLinks();
  });
  const edit = document.createElement('button');
  edit.textContent = 'edit url';
  edit.addEventListener('click', async () => {
    const url = prompt('destination url', link.url);
    if (!url) return;
    try {
      await api('/api/links/' + link.code, {
        method: 'PATCH', body: JSON.stringify({ url }),
      });
      loadLinks();
    } catch (err) { $('#links-status').textContent = err.message; }
  });
  const del = document.createElement('button');
  del.textContent = 'delete';
  del.addEventListener('click', async () => {
    if (!confirm(`delete ${link.slug || link.code}?`)) return;
    await api('/api/links/' + link.code, { method: 'DELETE' });
    loadLinks();
  });
  actions.append(toggle, edit, del);
  row.append(head, dest, copies, actions);
  return row;
}

// --- settings ---
async function loadSettings() {
  try {
    const status = await api('/api/auth');
    const enrolled = Object.entries(status.enrolled_by_rp || {})
      .map(([rp, n]) => `${rp}: ${n}`).join(' · ') || 'none enrolled yet';
    $('#auth-summary').textContent = 'passkeys — ' + enrolled;
    const { credentials, rp } = await api('/api/auth/passkey', {
      method: 'POST', body: JSON.stringify({ action: 'list' }),
    });
    const list = $('#cred-list');
    list.replaceChildren();
    for (const c of credentials) {
      const row = document.createElement('div');
      row.className = 'copy-row';
      const label = document.createElement('span');
      label.textContent = `${rp} · enrolled ${new Date(c.created_at * 1000).toLocaleDateString()}`;
      const btn = document.createElement('button');
      btn.textContent = 'remove';
      btn.addEventListener('click', async () => {
        if (!confirm('remove this passkey?')) return;
        await api('/api/auth/passkey', {
          method: 'POST',
          body: JSON.stringify({ action: 'remove', id: c.id }),
        });
        loadSettings();
      });
      row.append(label, btn);
      list.append(row);
    }
  } catch (err) {
    $('#settings-status').textContent = err.message;
  }
}

$('#enroll').addEventListener('click', async () => {
  try {
    const opts = await api('/api/auth/passkey', {
      method: 'POST', body: JSON.stringify({ action: 'register-options' }),
    });
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: b64urlToBuf(opts.challenge),
        rp: opts.rp,
        user: {
          id: b64urlToBuf(opts.user.id),
          name: opts.user.name,
          displayName: opts.user.displayName,
        },
        pubKeyCredParams: opts.pubKeyCredParams,
        authenticatorSelection: opts.authenticatorSelection,
        excludeCredentials: opts.excludeCredentials.map((c) => ({
          type: c.type, id: b64urlToBuf(c.id), transports: c.transports,
        })),
        attestation: opts.attestation,
        timeout: opts.timeout,
      },
    });
    await api('/api/auth/passkey', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        id: bufToB64url(cred.rawId),
        transports: cred.response.getTransports ? cred.response.getTransports() : [],
        response: {
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          attestationObject: bufToB64url(cred.response.attestationObject),
        },
      }),
    });
    $('#settings-status').textContent = 'passkey enrolled ✓';
    loadSettings();
  } catch (err) {
    $('#settings-status').textContent = err.message;
  }
});

$('#logout').addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST', body: '{}' });
  location.href = '/login';
});

// --- boot ---
(async () => {
  const status = await api('/api/auth').catch(() => ({ logged_in: false }));
  if (status.logged_in) {
    $('#tabs').hidden = false;
    showPane(location.pathname === '/login' ? 'new' : 'new');
  } else {
    showPane('login');
  }
})();
