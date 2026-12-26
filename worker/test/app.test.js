// Tests of the approver app (docs/APP.md): pairing, passkey sign-in,
// deciding from the app, and Web Push, in Miniflare with all outbound
// requests (Telegram and the push service) caught here.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Miniflare } from 'miniflare';
import { encryptPush } from '../src/index.js';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const ORIGIN = 'http://ra.test';
const APPROVER = 4242;
const WEBHOOK_SECRET = 'test-webhook-secret';

let mf;
const tg = []; // telegram calls
const pushes = []; // push service calls
let tgDown = false;
let pushStatus = 201;

const signing = crypto.generateKeyPairSync('ed25519');
const host = crypto.generateKeyPairSync('ed25519');
const hostPub = host.publicKey.export({ format: 'jwk' }).x;

// The "phone": a passkey, and a push subscription's keys.
const passkey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const credId = b64u(crypto.randomBytes(16));
const ua = crypto.createECDH('prime256v1');
ua.generateKeys();
const uaAuth = crypto.randomBytes(16);
const ENDPOINT = 'https://fcm.googleapis.com/fcm/send/test-device';

before(async () => {
  mf = new Miniflare({
    modules: true,
    scriptPath: new URL('../src/index.js', import.meta.url).pathname,
    compatibilityDate: '2025-09-01',
    durableObjects: { STATE: 'State' },
    bindings: {
      TELEGRAM_API: 'http://tg.test',
      TELEGRAM_BOT_TOKEN: 'x',
      TELEGRAM_CHAT_ID: String(APPROVER),
      TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET,
      APPROVER_IDS: String(APPROVER),
      SIGNING_KEY: b64u(signing.privateKey.export({ format: 'der', type: 'pkcs8' })),
      ADMIN_KEYS: '',
      ANDROID_APP: 'org.example.app:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB',
    },
    outboundService: async (req) => {
      const url = new URL(req.url);
      if (url.hostname === 'tg.test') {
        const method = url.pathname.split('/').pop();
        tg.push({ method, params: await req.json() });
        if (tgDown) return Response.json({ ok: false, description: 'down' }, { status: 502 });
        return Response.json({ ok: true, result: method === 'sendMessage' ? { message_id: tg.length } : true });
      }
      pushes.push({ url: req.url, headers: Object.fromEntries(req.headers), body: Buffer.from(await req.arrayBuffer()) });
      return new Response(null, { status: pushStatus });
    },
  });
  // An enrolled host to make requests with.
  const r = await (await mf.dispatchFetch(ORIGIN + '/v1/enroll', {
    method: 'POST', body: JSON.stringify({ name: 'web1', key: hostPub, nonce: b64u(crypto.randomBytes(16)) }),
  })).json();
  await click(`e:${r.id}:a`);
});

after(async () => {
  await mf.dispose();
});

async function click(data, from = APPROVER) {
  const res = await mf.dispatchFetch(ORIGIN + '/telegram/webhook', {
    method: 'POST',
    headers: { 'X-Telegram-Bot-Api-Secret-Token': WEBHOOK_SECRET, 'Content-Type': 'application/json' },
    body: JSON.stringify({ callback_query: { id: 'cq', from: { id: from, first_name: 'tester' }, data } }),
  });
  assert.equal(res.status, 200);
  return tg.filter((c) => c.method === 'answerCallbackQuery').at(-1).params.text;
}

function signed(method, path, body = '') {
  const ts = String(Math.floor(Date.now() / 1000));
  const msg = `RA1\n${method}\n${path}\n${ts}\n${b64u(sha(body))}`;
  return mf.dispatchFetch(ORIGIN + path, {
    method, body: method === 'GET' ? undefined : body,
    headers: { 'RA-Key-Id': 'host:web1', 'RA-Timestamp': ts, 'RA-Signature': b64u(crypto.sign(null, Buffer.from(msg), host.privateKey)) },
  });
}

async function accessRequest(user = 'alice') {
  const res = await signed('POST', '/v1/access', JSON.stringify({ service: 'ssh', user, nonce: b64u(crypto.randomBytes(16)) }));
  return { status: res.status, ...(await res.json()) };
}

async function api(path, body, cookie = '', origin = ORIGIN) {
  const res = await mf.dispatchFetch(ORIGIN + path, {
    method: body === undefined ? 'GET' : 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: { Origin: origin, Cookie: cookie, 'Content-Type': 'application/json' },
  });
  return { status: res.status, data: await res.json().catch(() => null), cookie: res.headers.get('set-cookie') };
}

function clientData(type, challenge, origin = ORIGIN) {
  return b64u(JSON.stringify({ type, challenge, origin }));
}

// What navigator.credentials.get returns, as the app posts it.
function assertion(challenge, { key = passkey.privateKey, id = credId, flags = 0x05, rp = 'ra.test', origin = ORIGIN } = {}) {
  const cd = clientData('webauthn.get', challenge, origin);
  const ad = Buffer.concat([sha(rp), Buffer.from([flags]), Buffer.alloc(4)]);
  const sig = crypto.sign('sha256', Buffer.concat([ad, sha(unb64u(cd))]), key);
  return { id, client_data_json: cd, authenticator_data: b64u(ad), signature: b64u(sig) };
}

async function challenge(purpose, cookie = '', decision = {}) {
  const r = await api('/app/api/challenge', { purpose, ...decision }, cookie);
  assert.equal(r.status, 200, JSON.stringify(r.data));
  return r.data.challenge;
}

let cookie = '';
async function signIn() {
  const r = await api('/app/api/login', { assertion: assertion(await challenge('login')) });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.cookie, /^__Host-ra=[A-Za-z0-9_-]{43}; Path=\/; Secure; HttpOnly; SameSite=Strict/);
  return r.cookie.split(';')[0];
}

function decryptPush(body) {
  const salt = body.subarray(0, 16);
  assert.equal(body.readUInt32BE(16), 4096);
  const asPub = body.subarray(21, 21 + body[20]);
  const ct = body.subarray(21 + body[20]);
  const shared = ua.computeSecret(asPub);
  const ikm = crypto.hkdfSync('sha256', shared, uaAuth, Buffer.concat([Buffer.from('WebPush: info\0'), ua.getPublicKey(), asPub]), 32);
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, 'Content-Encoding: aes128gcm\0', 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, 'Content-Encoding: nonce\0', 12));
  const d = crypto.createDecipheriv('aes-128-gcm', cek, nonce, { authTagLength: 16 });
  d.setAuthTag(ct.subarray(-16));
  const pt = Buffer.concat([d.update(ct.subarray(0, -16)), d.final()]);
  assert.equal(pt.at(-1), 2);
  return JSON.parse(pt.subarray(0, -1));
}

function checkVapid(headers, pushKey) {
  const m = /^vapid t=([^,]+), k=(.+)$/.exec(headers.authorization);
  assert.ok(m, headers.authorization);
  assert.equal(m[2], pushKey);
  const [h, p, s] = m[1].split('.');
  const raw = unb64u(m[2]);
  const key = crypto.createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', x: b64u(raw.subarray(1, 33)), y: b64u(raw.subarray(33)) } });
  assert.ok(crypto.verify('sha256', Buffer.from(`${h}.${p}`), { key, dsaEncoding: 'ieee-p1363' }, unb64u(s)), 'VAPID signature');
  const claims = JSON.parse(unb64u(p));
  assert.equal(claims.aud, 'https://fcm.googleapis.com');
  assert.equal(claims.sub, ORIGIN);
  assert.ok(claims.exp > Date.now() / 1000);
}

test('push encryption matches the example in RFC 8291', async () => {
  const sub = crypto.webcrypto.subtle;
  const asPub = unb64u('BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8');
  const jwk = { kty: 'EC', crv: 'P-256', x: b64u(asPub.subarray(1, 33)), y: b64u(asPub.subarray(33)) };
  const sender = {
    publicKey: await sub.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []),
    privateKey: await sub.importKey('jwk', { ...jwk, d: 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw' }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']),
  };
  const out = await encryptPush(
    Buffer.from('When I grow up, I want to be a watermelon'),
    unb64u('BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4'),
    unb64u('BTBZMqHH6r4Tts7J_aSIgg'),
    unb64u('DGv6ra1nlYgDCS1FRnbzlw'),
    sender,
  );
  assert.equal(b64u(out),
    'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN');
});

test('the app page and its files', async () => {
  const page = await mf.dispatchFetch(ORIGIN + '/app/');
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /script-src 'nonce-/);
  assert.match(await page.text(), /<link rel="manifest" href="\/app\/manifest.webmanifest">/);
  const redirect = await mf.dispatchFetch(ORIGIN + '/app', { redirect: 'manual' });
  assert.equal(redirect.status, 308);
  for (const [path, type] of [['/app/sw.js', 'text/javascript'], ['/app/manifest.webmanifest', 'application/manifest+json'], ['/app/icon.svg', 'image/svg+xml']]) {
    const res = await mf.dispatchFetch(ORIGIN + path);
    assert.equal(res.status, 200, path);
    assert.equal(res.headers.get('content-type'), type);
    await res.arrayBuffer();
  }
  assert.equal((await api('/app/api/state')).status, 401);
  // The Android wrapper (TWA) is vouched for by the configured package and key.
  const links = await mf.dispatchFetch(ORIGIN + '/.well-known/assetlinks.json');
  assert.deepEqual(await links.json(), [{
    relation: ['delegate_permission/common.handle_all_urls'],
    target: { namespace: 'android_app', package_name: 'org.example.app', sha256_cert_fingerprints: ['AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB'] },
  }]);
});

test('pairing a device needs a confirmed code', async () => {
  // A post from another site is refused before anything else.
  assert.equal((await api('/app/api/challenge', { purpose: 'pair' }, '', 'https://evil.test')).status, 403);
  const registration = async () => ({
    id: credId, alg: -7, public_key: b64u(passkey.publicKey.export({ type: 'spki', format: 'der' })),
    client_data_json: clientData('webauthn.create', await challenge('pair')),
  });
  // A login challenge cannot be used to pair.
  const wrong = { ...(await registration()), client_data_json: clientData('webauthn.create', await challenge('login')) };
  assert.equal((await api('/app/api/pair', { registration: wrong })).status, 400);

  const reg = await registration();
  const r = await api('/app/api/pair', { label: 'Phone', registration: reg });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.data.code, /^\d{3} \d{3}$/);
  // The same challenge only once.
  assert.equal((await api('/app/api/pair', { label: 'Phone', registration: reg })).status, 409);
  const sent = tg.filter((c) => c.method === 'sendMessage').at(-1).params;
  assert.ok(sent.text.includes(r.data.code), 'the code is in the message');
  assert.deepEqual(sent.reply_markup.inline_keyboard.flat().map((b) => b.callback_data), [`q:${r.data.id}:a`, `q:${r.data.id}:d`]);

  // Not paired yet: no sign-in.
  assert.equal((await api('/app/api/login', { assertion: assertion(await challenge('login')) })).status, 403);
  assert.equal((await api('/app/api/pair/status', { id: r.data.id })).data.status, 'pending');
  assert.equal(await click(`q:${r.data.id}:a`, 999), 'You are not an approver.');
  await click(`q:${r.data.id}:a`);
  assert.equal((await api('/app/api/pair/status', { id: r.data.id })).data.status, 'approved');
  // A paired passkey is never replaced by pairing it again.
  assert.equal((await api('/app/api/pair', { label: 'Again', registration: await registration() })).status, 409);
  cookie = await signIn();
});

test('signing in checks the passkey signature, site, user verification and challenge', async () => {
  const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const bad = [
    { key: other.privateKey }, // not the paired key
    { flags: 0x01 }, // no user verification
    { rp: 'evil.test' }, // a passkey for another site
    { origin: 'https://evil.test' },
  ];
  for (const opts of bad) {
    const r = await api('/app/api/login', { assertion: assertion(await challenge('login'), opts) });
    assert.ok(r.status === 400 || r.status === 403, `${JSON.stringify(Object.keys(opts))}: ${r.status}`);
  }
  // A challenge only once, and only for what it was asked for.
  const c = await challenge('login');
  assert.equal((await api('/app/api/login', { assertion: assertion(c) })).status, 200);
  assert.equal((await api('/app/api/login', { assertion: assertion(c) })).status, 409);
  const forDecide = await challenge('decide', cookie, { kind: 'r', id: '0'.repeat(32), choice: 'a' });
  assert.equal((await api('/app/api/login', { assertion: assertion(forDecide) })).status, 400);
  // A tampered challenge.
  const forged = b64u(Buffer.from(unb64u(await challenge('login')).toString().replace(/^login\./, 'login.x')));
  assert.equal((await api('/app/api/login', { assertion: assertion(forged) })).status, 400);
});

test('push: subscribe, an encrypted notification per request, deciding in the app', async () => {
  const refused = await api('/app/api/push', { endpoint: 'https://permanently-removed.invalid/fcm/send/x', keys: { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) } }, cookie);
  assert.deepEqual([refused.status, refused.data.error], [400, 'unsupported push service: permanently-removed.invalid']);
  assert.equal((await api('/app/api/push/test', {}, cookie)).data.sent, 0, 'nothing to send to yet');
  // The endpoint Brave hands out is accepted; other google.com hosts are not.
  const keys = { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) };
  assert.equal((await api('/app/api/push', { endpoint: 'https://jmt17.google.com/fcm/send/x', keys }, cookie)).status, 200);
  assert.equal((await api('/app/api/push', { endpoint: 'https://accounts.google.com/x', keys }, cookie)).status, 400);
  assert.equal((await api('/app/api/push', { endpoint: ENDPOINT, keys: { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) } })).status, 401);
  const state0 = await api('/app/api/state', undefined, cookie);
  assert.equal(state0.status, 200);
  assert.equal(state0.data.label, 'Phone');
  assert.equal((await api('/app/api/push', { endpoint: ENDPOINT + '-old', keys: { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) } }, cookie)).status, 200);
  assert.equal((await api('/app/api/push', { endpoint: ENDPOINT, keys: { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) } }, cookie)).status, 200);

  pushes.length = 0;
  const req = await accessRequest();
  assert.equal(req.status, 200);
  assert.equal(pushes.length, 1);
  assert.equal(pushes[0].url, ENDPOINT);
  assert.equal(pushes[0].headers['content-encoding'], 'aes128gcm');
  assert.equal(pushes[0].headers.urgency, 'high');
  checkVapid(pushes[0].headers, state0.data.push_key);
  const note = decryptPush(pushes[0].body);
  // The test button reaches this device only, and says what the push service answered.
  const second = await signIn();
  assert.equal((await api('/app/api/push', { endpoint: ENDPOINT + '-other', keys: { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) } }, second)).status, 200);
  pushes.length = 0;
  const test = await api('/app/api/push/test', {}, cookie);
  assert.deepEqual(test.data, { sent: 1, statuses: [201] });
  assert.deepEqual(pushes.map((p) => p.url), [ENDPOINT]);
  assert.equal(decryptPush(pushes[0].body).tag, 'test');
  assert.equal((await api('/app/api/push/test', {})).status, 401);
  await api('/app/api/logout', {}, second);
  assert.deepEqual(note, { title: '🔐 SSH login on web1', tag: req.id, silent: false });

  const state = (await api('/app/api/state', undefined, cookie)).data;
  const item = state.open.find((i) => i.id === req.id);
  assert.ok(item, 'the request is listed');
  assert.match(item.text, /^🔐 SSH login on web1\nUser: alice/);
  assert.deepEqual(item.buttons.map((b) => b.choice), ['a', 'o', 'd']);

  // Approving takes the passkey; the session alone is not enough.
  assert.equal((await api('/app/api/decide', { kind: 'r', id: req.id, choice: 'a' }, cookie)).status, 400);
  const login = await challenge('login');
  assert.equal((await api('/app/api/decide', { kind: 'r', id: req.id, choice: 'a', assertion: assertion(login) }, cookie)).status, 400);
  // A signature for another request, or another choice, does not count.
  const other = await accessRequest('carol');
  for (const dec of [{ kind: 'r', id: other.id, choice: 'a' }, { kind: 'r', id: req.id, choice: 'o' }]) {
    const sig = assertion(await challenge('decide', cookie, dec));
    assert.equal((await api('/app/api/decide', { kind: 'r', id: req.id, choice: 'a', assertion: sig }, cookie)).status, 400);
  }
  const dec = { kind: 'r', id: req.id, choice: 'a' };
  const d = await api('/app/api/decide', { ...dec, assertion: assertion(await challenge('decide', cookie, dec)) }, cookie);
  assert.deepEqual(d.data, { status: 'approved' });
  const st = await (await signed('GET', `/v1/access/${req.id}`)).json();
  assert.equal(st.status, 'approved');
  assert.ok(st.grant);
  assert.match(tg.filter((c) => c.method === 'editMessageText').at(-1).params.text, /Approved by Phone \(app\)/);

  // The window shows as active and can be revoked with the session.
  const active = (await api('/app/api/state', undefined, cookie)).data.active.find((i) => i.id === req.id);
  assert.deepEqual(active.buttons.map((b) => b.choice), ['d']);
  assert.equal(active.kind, 'g');
  assert.deepEqual((await api('/app/api/decide', { kind: 'g', id: req.id, choice: 'd' }, cookie)).data, { status: 'revoked' });
  assert.ok(!(await api('/app/api/state', undefined, cookie)).data.active.some((i) => i.id === req.id));

  // Denying takes only the session.
  const req2 = await accessRequest('bob');
  assert.deepEqual((await api('/app/api/decide', { kind: 'r', id: req2.id, choice: 'd' }, cookie)).data, { status: 'denied' });
  assert.equal((await (await signed('GET', `/v1/access/${req2.id}`)).json()).status, 'denied');
});

test('a request gets through when only one of Telegram and push works', async () => {
  tgDown = true;
  try {
    pushes.length = 0;
    assert.equal((await accessRequest()).status, 200, 'push alone is enough');
    assert.equal(pushes.length, 1);
    pushStatus = 410; // the device unsubscribed: dropped, and now nothing reaches the approver
    assert.equal((await accessRequest()).status, 502);
    pushes.length = 0;
    assert.equal((await accessRequest()).status, 502);
    assert.equal(pushes.length, 0, 'the gone subscription was removed');
  } finally {
    tgDown = false;
    pushStatus = 201;
  }
  assert.equal((await accessRequest()).status, 200, 'Telegram alone is enough');
});

test('signing out ends the session and its notifications', async () => {
  assert.equal((await api('/app/api/push', { endpoint: ENDPOINT, keys: { p256dh: b64u(ua.getPublicKey()), auth: b64u(uaAuth) } }, cookie)).status, 200);
  const out = await api('/app/api/logout', {}, cookie);
  assert.equal(out.status, 200);
  assert.match(out.cookie, /Max-Age=0/);
  assert.equal((await api('/app/api/state', undefined, cookie)).status, 401);
  pushes.length = 0;
  await accessRequest();
  assert.equal(pushes.length, 0);
});

test('at most three pairings wait at once, also when posted together', async () => {
  const one = async () => {
    const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return api('/app/api/pair', { label: 'x', registration: {
      id: b64u(crypto.randomBytes(16)), alg: -7, public_key: b64u(k.publicKey.export({ type: 'spki', format: 'der' })),
      client_data_json: clientData('webauthn.create', await challenge('pair')),
    } });
  };
  const codes = (await Promise.all([one(), one(), one(), one(), one(), one()])).map((r) => r.status);
  assert.equal(codes.filter((c) => c === 200).length, 3, JSON.stringify(codes));
  assert.equal(codes.filter((c) => c === 429).length, 3, JSON.stringify(codes));
});
