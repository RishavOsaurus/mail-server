'use strict';
const crypto = require('crypto');

const MAX_SKEW_SECONDS = 120;

/* The website signs  "<timestamp>.<raw body>"  with the shared secret (HMAC-SHA256, hex)
   and sends the timestamp and signature in two headers. */
function sign(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

function verify({ secret, timestamp, signature, rawBody, nowSeconds }) {
  if (!secret || !timestamp || !signature) return false;
  if (!/^\d{9,12}$/.test(String(timestamp))) return false;
  if (Math.abs(nowSeconds - Number(timestamp)) > MAX_SKEW_SECONDS) return false;
  if (!/^[0-9a-f]{64}$/.test(String(signature))) return false;
  const expected = Buffer.from(sign(secret, timestamp, rawBody), 'hex');
  const given = Buffer.from(String(signature), 'hex');
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

module.exports = { sign, verify, MAX_SKEW_SECONDS };
