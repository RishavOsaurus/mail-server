'use strict';
/* Makes one signed test call, to try the function on your own computer or on Vercel.
     SHARED_SECRET=... node scripts/sign-and-call.js https://your-project.vercel.app/api/send callback
   It sends only an id and a kind, exactly like the website does. */
const crypto = require('crypto');
const { sign } = require('../lib/verify');
const [url, kind = 'callback'] = process.argv.slice(2);
const secret = process.env.SHARED_SECRET;
if (!url || !secret) { console.error('Usage: SHARED_SECRET=... node scripts/sign-and-call.js <url> [callback|appointment]'); process.exit(1); }
const body = JSON.stringify({ id: 'test_' + crypto.randomBytes(6).toString('hex'), kind });
const ts = String(Math.floor(Date.now() / 1000));
fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-lawgical-timestamp': ts, 'x-lawgical-signature': sign(secret, ts, body) }, body })
  .then(async (r) => console.log(r.status, await r.text()))
  .catch((e) => { console.error('Call failed:', e.message); process.exit(1); });
