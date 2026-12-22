'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { sign, verify } = require('../lib/verify');

const secret = 'unit-test-secret-not-real';
const now = 1_800_000_000;
const body = '{"id":"req_0123456789","kind":"callback"}';

test('a correct signature passes', () => {
  const ts = String(now);
  assert.equal(verify({ secret, timestamp: ts, signature: sign(secret, ts, body), rawBody: body, nowSeconds: now }), true);
});
test('a signature of the wrong length or format fails without throwing', () => {
  for (const signature of ['', 'abc', 'z'.repeat(64), 'a'.repeat(63), 'a'.repeat(65)]) {
    assert.equal(verify({ secret, timestamp: String(now), signature, rawBody: body, nowSeconds: now }), false);
  }
});
test('a timestamp that is not a plain number fails', () => {
  for (const timestamp of ['abc', '1e9', '-5', '', undefined]) {
    assert.equal(verify({ secret, timestamp, signature: sign(secret, String(timestamp), body), rawBody: body, nowSeconds: now }), false);
  }
});
test('an empty secret never verifies, even with a matching empty-key signature', () => {
  const ts = String(now);
  assert.equal(verify({ secret: '', timestamp: ts, signature: sign('', ts, body), rawBody: body, nowSeconds: now }), false);
});
test('the edge of the allowed clock difference', () => {
  const ok = String(now - 120), late = String(now - 121);
  assert.equal(verify({ secret, timestamp: ok, signature: sign(secret, ok, body), rawBody: body, nowSeconds: now }), true);
  assert.equal(verify({ secret, timestamp: late, signature: sign(secret, late, body), rawBody: body, nowSeconds: now }), false);
});
