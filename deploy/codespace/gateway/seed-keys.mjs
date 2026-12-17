#!/usr/bin/env node
// Seed provider keys into FreeLLMAPI from the environment.
//
// The gateway does NOT read provider credentials from the environment: keys live
// encrypted in its api_keys table (server/src/routes/keys.ts:815 writes them,
// server/src/services/router.ts:1877 decrypts them per request). So the only way
// a CI secret reaches the gateway is through this script, which POSTs each one.
//
// Env, all required unless noted:
//   ARTEX_GATEWAY_URL        e.g. http://127.0.0.1:3001
//   ARTEX_GATEWAY_EMAIL      dashboard account
//   ARTEX_GATEWAY_PASSWORD   dashboard password
//   ARTEX_KEY_<PROVIDER>_<N> the key, e.g. ARTEX_KEY_OPENROUTER_1
//   ARTEX_ENCRYPTION_KEY     optional: asserted, never used to encrypt here. If
//                            set, it must match the gateway's, because keys sealed
//                            under one encryption key are unreadable under another.
//
// Idempotent: a (platform,label) that already exists is left alone and reported
// as present. Never logs a key value - only the platform and label it seeded.

const URL_BASE = (process.env.ARTEX_GATEWAY_URL || 'http://127.0.0.1:3001').replace(/\/$/, '');
const EMAIL = process.env.ARTEX_GATEWAY_EMAIL;
const PASSWORD = process.env.ARTEX_GATEWAY_PASSWORD;

function die(msg) {
  console.error('[seed-keys] ' + msg);
  process.exit(1);
}

if (!EMAIL || !PASSWORD) die('ARTEX_GATEWAY_EMAIL and ARTEX_GATEWAY_PASSWORD are required');

// A key sealed under one encryption key is unreadable under another. If the
// operator supplies one, insist it looks like the 64-hex key the gateway wants.
const enc = process.env.ARTEX_ENCRYPTION_KEY;
if (enc && !/^[0-9a-f]{64}$/i.test(enc.trim())) {
  die('ARTEX_ENCRYPTION_KEY must be 64 hex characters; a mismatched key makes every stored provider key unreadable');
}

const wanted = Object.entries(process.env)
  .filter(([k, v]) => /^ARTEX_KEY_[A-Z0-9_]+$/.test(k) && v && v.trim())
  .map(([k, v]) => {
    const m = k.match(/^ARTEX_KEY_([A-Z0-9_]+?)_(\d+)$/);
    if (!m) return null;
    return { platform: m[1].toLowerCase(), label: 'ci-' + m[2], key: v.trim(), envName: k };
  })
  .filter(Boolean);

if (wanted.length === 0) {
  console.log('[seed-keys] no ARTEX_KEY_<PROVIDER>_<N> variables set; nothing to seed');
  process.exit(0);
}

// A fresh gateway has no account at all: `POST /api/auth/setup` creates the
// first one, and it is allowed without a setup code when the request comes from
// loopback (server/src/routes/auth.ts:359, isLoopbackRemote). So the seeder can
// bootstrap its own account instead of failing on a login nobody created.
async function ensureAccount() {
  const res = await fetch(URL_BASE + '/api/auth/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });
  if (res.ok) { console.log('[seed-keys] created the first dashboard account'); return; }
  if (res.status === 409) { return; } // already set up - the login below is the real test
  const text = await res.text();
  console.error('[seed-keys] setup returned HTTP ' + res.status + ': ' + text.slice(0, 160));
}

async function login() {
  const res = await fetch(URL_BASE + '/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
  });
  if (!res.ok) die('login failed: HTTP ' + res.status + ' ' + (await res.text()).slice(0, 200));
  const cookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const body = await res.json().catch(() => ({}));
  const cookie = cookies.map(c => c.split(';')[0]).join('; ');
  if (cookie) return { cookie, token: body.token || '' };
  if (body.token) return { cookie: '', token: body.token };
  die('login returned neither a cookie nor a token');
}

async function existing(auth) {
  const res = await fetch(URL_BASE + '/api/keys', {
    headers: { ...(auth.cookie ? { Cookie: auth.cookie } : {}), ...(auth.token ? { Authorization: 'Bearer ' + auth.token } : {}) },
  });
  if (!res.ok) die('listing keys failed: HTTP ' + res.status);
  const body = await res.json();
  const rows = Array.isArray(body) ? body : body.keys || body.data || [];
  return new Set(rows.map(r => (r.platform || '') + '/' + (r.label || '')));
}

await ensureAccount();
const auth = await login();
const have = await existing(auth);
let added = 0, present = 0, failed = 0;
const results = [];

for (const w of wanted) {
  if (have.has(w.platform + '/' + w.label)) {
    console.log(`[seed-keys] present  ${w.platform}/${w.label} (from ${w.envName})`);
    present++;
    results.push({ platform: w.platform, label: w.label, result: 'already present' });
    continue;
  }
  const res = await fetch(URL_BASE + '/api/keys', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(auth.cookie ? { Cookie: auth.cookie } : {}),
      ...(auth.token ? { Authorization: 'Bearer ' + auth.token } : {}),
    },
    body: JSON.stringify({ platform: w.platform, label: w.label, key: w.key }),
  });
  if (res.ok) {
    console.log(`[seed-keys] seeded   ${w.platform}/${w.label} (from ${w.envName})`);
    added++;
    results.push({ platform: w.platform, label: w.label, result: 'seeded' });
  } else {
    // Never echo the body verbatim: a provider error can quote the key back.
    console.error(`[seed-keys] FAILED   ${w.platform}/${w.label} HTTP ${res.status}`);
    failed++;
    results.push({ platform: w.platform, label: w.label, result: 'failed HTTP ' + res.status });
  }
}

// The pool is the point: one dead provider must never take the others with it.
// So a per-provider failure is recorded and the run continues, and the exit code
// answers one question only - did anything get seeded at all?
const summary = `[seed-keys] done: ${added} seeded, ${failed} failed` +
  (present > 0 ? `, ${present} already present` : '');
console.log(summary);

// Record per-provider outcomes where a CI run can show them, without ever
// writing a key value: platform, label and result only.
if (process.env.GITHUB_STEP_SUMMARY) {
  try {
    const fs = await import('node:fs');
    const rows = results.map(r => `| ${r.platform}/${r.label} | ${r.result} |`).join('\n');
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,
      `### Gateway key seeding\n\n| key | result |\n|---|---|\n${rows}\n\n${summary}\n`);
  } catch (e) {
    console.error('[seed-keys] could not write the step summary: ' + e.message);
  }
}

if (added > 0) {
  // Partial is a pass: the pool works, and the failed providers are named above.
  process.exit(0);
}
if (failed > 0) {
  console.error('[seed-keys] nothing was seeded and ' + failed + ' provider(s) failed');
  process.exit(1);
}
process.exit(0);
