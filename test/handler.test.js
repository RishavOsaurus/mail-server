'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const { createHandler, makeSeen, MAX_BODY_BYTES } = require('../lib/handler');
const { sign } = require('../lib/verify');

const SECRET = 'test-secret-not-real-0123456789abcdef';
const NOW = 1_800_000_000_000; // a fixed "now" in milliseconds
const env = { GMAIL_USER: 'sender@example.com', GMAIL_APP_PASSWORD: 'not-a-real-password', SHARED_SECRET: SECRET, ALERT_TO: 'firm@example.com', DASHBOARD_URL: 'https://example.com/admin' };

function setup(overrides = {}) {
  const sent = [];
  const transport = { sendMail: async (m) => { if (overrides.fail) throw Object.assign(new Error('smtp down'), { code: 'ECONNECTION' }); sent.push(m); } };
  const handler = createHandler({ env: overrides.env || env, getTransport: () => transport, now: () => NOW, seen: makeSeen() });
  return { sent, handler };
}
function call(handler, { method = 'POST', body = '', headers = {}, signed = true, tsOffset = 0, secret = SECRET } = {}) {
  const raw = typeof body === 'string' ? body : JSON.stringify(body);
  const ts = String(Math.floor(NOW / 1000) + tsOffset);
  const h = { ...headers };
  if (signed) { h['x-lawgical-timestamp'] = ts; h['x-lawgical-signature'] = sign(secret, ts, raw); }
  const req = Readable.from([Buffer.from(raw)]); req.method = method; req.headers = h;
  return new Promise((resolve) => {
    const res = { statusCode: 0, headers: {}, setHeader(k, v) { this.headers[k.toLowerCase()] = v; }, end(b) { resolve({ status: this.statusCode, body: b ? JSON.parse(b) : null, headers: this.headers }); } };
    handler(req, res);
  });
}
const good = { id: 'req_0123456789', kind: 'callback' };

test('a signed, valid call sends exactly one short email to the fixed address', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: good });
  assert.equal(r.status, 200); assert.equal(r.body.ok, true);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, 'firm@example.com');
  assert.match(sent[0].subject, /callback request/);
  assert.ok(sent[0].text.includes('req_0123456789'));
  assert.ok(sent[0].text.includes('https://example.com/admin'));
  assert.match(sent[0].text, /Received: .*Nepal time/);
});

test('a wrong signature is refused and nothing is sent', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: good, secret: 'a-different-secret' });
  assert.equal(r.status, 401); assert.equal(sent.length, 0);
});

test('a call with no signature is refused', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: good, signed: false });
  assert.equal(r.status, 401); assert.equal(sent.length, 0);
});

test('a tampered body is refused', async () => {
  const { handler, sent } = setup();
  const raw = JSON.stringify(good); const ts = String(Math.floor(NOW / 1000));
  const req = Readable.from([Buffer.from(JSON.stringify({ ...good, kind: 'appointment' }))]);
  req.method = 'POST'; req.headers = { 'x-lawgical-timestamp': ts, 'x-lawgical-signature': sign(SECRET, ts, raw) };
  const r = await new Promise((resolve) => handler(req, { statusCode: 0, setHeader() {}, end(b) { resolve({ status: this.statusCode, body: JSON.parse(b) }); } }));
  assert.equal(r.status, 401); assert.equal(sent.length, 0);
});

test('an old timestamp is refused (replay)', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: good, tsOffset: -600 });
  assert.equal(r.status, 401); assert.equal(sent.length, 0);
});

test('a timestamp from the future is refused', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: good, tsOffset: 600 });
  assert.equal(r.status, 401); assert.equal(sent.length, 0);
});

test('only POST is accepted', async () => {
  const { handler } = setup();
  for (const method of ['GET', 'PUT', 'DELETE']) {
    const r = await call(handler, { method, body: good });
    assert.equal(r.status, 405);
    assert.equal(r.headers.allow, 'POST');
  }
});

test('a body that is too large is refused', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: { ...good, pad: 'x'.repeat(MAX_BODY_BYTES + 10) } });
  assert.equal(r.status, 413); assert.equal(sent.length, 0);
});

test('bad ids and unknown kinds are refused', async () => {
  const { handler, sent } = setup();
  for (const body of [{ id: 'short', kind: 'callback' }, { id: 'req_0123456789', kind: 'spam' }, { id: '<script>alert(1)</script>', kind: 'callback' }, {}, []]) {
    const r = await call(handler, { body });
    assert.equal(r.status, 400, JSON.stringify(body));
  }
  assert.equal(sent.length, 0);
});

test('invalid JSON that is correctly signed is refused', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: '{not json' });
  assert.equal(r.status, 400); assert.equal(sent.length, 0);
});

test('the same request id is emailed only once', async () => {
  const { handler, sent } = setup();
  await call(handler, { body: good });
  const r = await call(handler, { body: good });
  assert.equal(r.status, 200); assert.equal(r.body.duplicate, true);
  assert.equal(sent.length, 1);
});

test('the call cannot choose the recipient, the subject or the content', async () => {
  const { handler, sent } = setup();
  await call(handler, { body: { ...good, id: 'req_abcdefghij', to: 'attacker@example.com', cc: 'x@example.com', subject: 'Hacked', text: 'Send money', html: '<b>x</b>', name: 'Secret Client', phone: '9841234567' } });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, 'firm@example.com');
  assert.ok(!sent[0].subject.includes('Hacked'));
  assert.ok(!sent[0].text.includes('Send money') && !sent[0].text.includes('Secret Client') && !sent[0].text.includes('9841234567'));
  assert.ok(!sent[0].html.includes('Secret Client'));
  assert.equal(sent[0].cc, undefined);
});

test('a failed email gives 502 and the request is not marked as sent, so a retry works', async () => {
  const failing = setup({ fail: true });
  const r1 = await call(failing.handler, { body: good });
  assert.equal(r1.status, 502);
  // a later retry on a working transport (same memory) must still send
  const sent = []; const seen = makeSeen();
  const h1 = createHandler({ env, getTransport: () => ({ sendMail: async () => { throw new Error('down'); } }), now: () => NOW, seen });
  await call(h1, { body: good });
  const h2 = createHandler({ env, getTransport: () => ({ sendMail: async (m) => { sent.push(m); } }), now: () => NOW, seen });
  const r2 = await call(h2, { body: good });
  assert.equal(r2.status, 200); assert.equal(sent.length, 1);
});

test('missing settings give a generic 500 and reveal nothing', async () => {
  const { handler, sent } = setup({ env: { ...env, GMAIL_APP_PASSWORD: '' } });
  const r = await call(handler, { body: good });
  assert.equal(r.status, 500);
  assert.deepEqual(r.body, { ok: false, error: 'not configured' });
  assert.equal(sent.length, 0);
});

test('responses are never cached and never contain secrets', async () => {
  const { handler } = setup();
  const r = await call(handler, { body: good });
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.ok(!JSON.stringify(r).includes(SECRET));
});

test('a daily summary carries two numbers and is emailed once', async () => {
  const { handler, sent } = setup();
  const r = await call(handler, { body: { id: 'summary_20261223', kind: 'summary', count: 4, waiting: 1 } });
  assert.equal(r.status, 200);
  assert.equal(sent.length, 1);
  assert.match(sent[0].subject, /daily summary/);
  assert.ok(sent[0].text.includes('last 24 hours: 4') && sent[0].text.includes('waiting for an alert: 1'));
  assert.ok(sent[0].html.includes('last 24 hours: 4'));
  const again = await call(handler, { body: { id: 'summary_20261223', kind: 'summary', count: 4, waiting: 1 } });
  assert.equal(again.body.duplicate, true); assert.equal(sent.length, 1);
});

test('a summary with missing, negative or odd numbers is refused', async () => {
  const { handler, sent } = setup();
  for (const extra of [{}, { count: 1 }, { count: -1, waiting: 0 }, { count: 1.5, waiting: 0 }, { count: '3', waiting: 0 }, { count: 1e9, waiting: 0 }]) {
    const r = await call(handler, { body: { id: 'summary_20261224', kind: 'summary', ...extra } });
    assert.equal(r.status, 400, JSON.stringify(extra));
  }
  assert.equal(sent.length, 0);
});

test('numbers sent with an ordinary alert are ignored', async () => {
  const { handler, sent } = setup();
  await call(handler, { body: { id: 'req_numbersignored', kind: 'callback', count: 99, waiting: 99 } });
  assert.ok(!sent[0].text.includes('99'));
});
