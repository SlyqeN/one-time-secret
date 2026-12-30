const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');
const { webcrypto } = require('node:crypto');

const html = fs.readFileSync('internal/server/web/index.html', 'utf8');
const qrScript = fs.readFileSync('internal/server/web/qr.js', 'utf8');
const mainScript = fs.readFileSync('internal/server/web/js/main.js', 'utf8');

function app(crypto = webcrypto, initialConfig = null) {
  const dom = new JSDOM(html, { url: 'http://localhost/#/', runScripts: 'outside-only', pretendToBeVisual: true });
  const w = dom.window;
  Object.defineProperty(w, 'crypto', { value: crypto });
  w.TextEncoder = TextEncoder;
  w.TextDecoder = TextDecoder;
  w.alert = () => {};
  w.confirm = () => true;
  w.fetch = async (url) => {
    if (String(url).startsWith('/api/v1/config')) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => initialConfig || {
          policies: [
            { id: 1, label: '10 минут', minutes: 10, is_default: false, is_active: true },
            { id: 2, label: '1 час', minutes: 60, is_default: true, is_active: true },
            { id: 3, label: '24 часа', minutes: 1440, is_default: false, is_active: true },
            { id: 4, label: '7 дней', minutes: 10080, is_default: false, is_active: true }
          ],
          user: null,
          max_payload_bytes: 4194304
        }
      };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({})
    };
  };
  w.eval(qrScript);
  w.eval(mainScript);
  return {
    dom,
    w,
    q: (sel) => w.document.querySelector(sel),
    part: (p) => w.document.querySelector(`[data-part="${p}"]`)
  };
}

const settle = (ms = 80) => new Promise((r) => setTimeout(r, ms));

test('composer renders TTL policies from config and validates empty submission', async () => {
  const { dom, q, part } = app();
  await settle();
  const ttl = part('ttl');
  assert.ok(ttl);
  assert.equal(ttl.options.length, 4);
  assert.equal(ttl.selectedOptions[0].textContent, '1 час');

  part('submit').click();
  await settle();
  assert.equal(part('error').hidden, false);
  assert.equal(q('#secret-text').getAttribute('aria-invalid'), 'true');
  dom.window.close();
});

test('end-to-end encryption creates secret link with 43-char key and decrypts on recipient view', async () => {
  const { dom, w, q, part } = app();
  await settle();

  let savedCiphertext = null;
  w.fetch = async (url, opts) => {
    if (String(url) === '/api/v1/secret' && opts?.method === 'POST') {
      const body = JSON.parse(opts.body);
      savedCiphertext = body.data;
      return {
        ok: true,
        status: 201,
        headers: { get: () => 'application/json' },
        json: async () => ({ slug: 'xY9zK1', expires_at: '2026-11-05T21:00:00Z' })
      };
    }
    if (String(url).includes('/status')) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => ({ has_password: false, expires_at: '2026-11-05T21:00:00Z' })
      };
    }
    if (String(url).includes('/api/v1/secret/xY9zK1') && opts?.method === 'POST') {
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => ({ data: savedCiphertext })
      };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({}) };
  };

  const message = 'Секретный пароль от БД: pg_2026!\n  С пробелами  ';
  q('#secret-text').value = message;
  part('submit').click();
  await settle();

  assert.ok(savedCiphertext);
  assert.doesNotMatch(savedCiphertext, /pg_2026/);
  assert.equal(part('result').hidden, false);
  const link = part('link').value;
  assert.match(link, /#\/secret\/xY9zK1#[A-Za-z0-9_-]{43}$/);

  // Navigate to recipient view
  w.location.hash = link.slice(link.indexOf('#/secret/'));
  await settle();
  assert.equal(part('slug').textContent, 'xY9zK1');

  part('reveal').click();
  await settle();
  assert.equal(part('revealed').hidden, false);
  assert.equal(part('text').textContent, message);
  dom.window.close();
});

test('encrypted secrets are not consumed when browser crypto is missing or key is malformed', async () => {
  for (const [crypto, badKey] of [[{}, 'a'.repeat(43)], [webcrypto, 'short-key']]) {
    const { dom, w, part } = app(crypto);
    await settle();
    let postCalls = 0;
    w.fetch = async (url, opts) => {
      if (opts?.method === 'POST') postCalls++;
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ has_password: false }) };
    };
    w.location.hash = `#/secret/abc123#${badKey}`;
    await settle();
    part('reveal').click();
    await settle();
    assert.equal(postCalls, 0);
    assert.equal(part('error').hidden, false);
    dom.window.close();
  }
});

test('wrong password decrements attempts and 403 locks the secret', async () => {
  const { dom, w, q, part } = app();
  await settle();
  let attempt = 0;
  w.fetch = async (url, opts) => {
    if (String(url).includes('/status')) {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ has_password: true }) };
    }
    if (opts?.method === 'POST') {
      attempt++;
      if (attempt < 3) {
        return {
          ok: false,
          status: 401,
          headers: { get: () => 'application/json' },
          json: async () => ({ error: 'wrong_password', message: 'Неверный пароль', attempts_left: 3 - attempt })
        };
      }
      return {
        ok: false,
        status: 403,
        headers: { get: () => 'application/json' },
        json: async () => ({ error: 'locked', message: 'Секрет заблокирован' })
      };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({}) };
  };

  w.location.hash = '#/secret/pwdsec';
  await settle();
  assert.equal(part('password-field').hidden, false);

  q('#open-password').value = 'wrong1';
  part('reveal').click();
  await settle();
  assert.equal(part('attempts').textContent, '2');
  assert.equal(part('error').hidden, false);

  q('#open-password').value = 'wrong2';
  part('reveal').click();
  await settle();
  assert.equal(part('attempts').textContent, '1');

  q('#open-password').value = 'wrong3';
  part('reveal').click();
  await settle();
  assert.equal(part('gone').hidden, false);
  dom.window.close();
});

test('file-only secret hides empty text box and shows attachment card', async () => {
  const { dom, w, part } = app();
  await settle();
  const payload = JSON.stringify({
    __ots_v: 2,
    text: '',
    file: { name: 'sample-report.pdf', size: 120400, type: 'application/pdf', data: 'VGVzdA==' }
  });
  w.fetch = async (url, opts) => {
    if (String(url).includes('/status')) {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ has_password: false }) };
    }
    if (opts?.method === 'POST') {
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ data: payload }) };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({}) };
  };

  w.location.hash = '#/secret/file1';
  await settle();
  part('reveal').click();
  await settle();

  assert.equal(part('text').hidden, true);
  assert.equal(part('copy').hidden, true);
  assert.equal(part('file').hidden, false);
  assert.equal(part('file-name').textContent, 'sample-report.pdf');
  dom.window.close();
});

test('authenticated admin sees navigation items and can open admin dashboard', async () => {
  const adminUser = { id: 1, login: 'admin', display_name: 'Администратор', role: 'admin', is_active: true };
  const { dom, w, q, part } = app(webcrypto, {
    policies: [{ id: 2, label: '1 час', minutes: 60, is_default: true, is_active: true }],
    user: adminUser,
    max_payload_bytes: 4194304
  });
  await settle();

  assert.equal(q('[data-nav="my"]').hidden, false);
  assert.equal(q('[data-nav="admin"]').hidden, false);

  w.fetch = async (url) => {
    if (String(url).startsWith('/api/v1/admin/stats')) {
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => ({
          users_total: 4,
          users_active: 4,
          secrets_total: 15,
          by_status: { active: 3, read: 9, burned: 2, expired: 1, locked: 0 },
          daily: [{ date: '2026-11-05', created: 5, opened: 4 }],
          events_24h: 20,
          warnings_24h: 1
        })
      };
    }
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({}) };
  };

  w.location.hash = '#/admin';
  await settle();
  assert.ok(part('tabs'));
  assert.match(part('panel').textContent, /15/);
  dom.window.close();
});
