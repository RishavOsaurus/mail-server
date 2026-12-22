'use strict';
const { verify } = require('./verify');

const MAX_BODY_BYTES = 2048;
const KINDS = { callback: 'callback request', appointment: 'appointment request', summary: 'daily summary' };
const ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

const escapeHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/* A small remembered list of request ids, so a repeated call is not emailed twice.
   It lives in memory, so it is a helper, not a guarantee: the website also records
   which requests were emailed and does not ask again. */
function makeSeen(limit = 500) {
  const ids = new Set();
  return {
    has: (id) => ids.has(id),
    add: (id) => { ids.add(id); if (ids.size > limit) ids.delete(ids.values().next().value); },
  };
}

function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(Object.assign(new Error('too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/* env and transport are passed in so the tests can use fakes. */
function createHandler({ env, getTransport, now = () => Date.now(), seen = makeSeen() }) {
  const reply = (res, status, body) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(body));
  };

  return async function handler(req, res) {
    if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return reply(res, 405, { ok: false, error: 'method' }); }

    const missing = ['GMAIL_USER', 'GMAIL_APP_PASSWORD', 'SHARED_SECRET', 'ALERT_TO'].filter((k) => !env[k]);
    if (missing.length) { console.error('Missing settings:', missing.join(', ')); return reply(res, 500, { ok: false, error: 'not configured' }); }

    let raw;
    try { raw = await readRaw(req, MAX_BODY_BYTES); }
    catch (e) { return reply(res, e.status || 400, { ok: false, error: e.status === 413 ? 'too large' : 'bad request' }); }

    const ok = verify({
      secret: env.SHARED_SECRET,
      timestamp: req.headers['x-lawgical-timestamp'],
      signature: req.headers['x-lawgical-signature'],
      rawBody: raw,
      nowSeconds: Math.floor(now() / 1000),
    });
    if (!ok) return reply(res, 401, { ok: false, error: 'not allowed' });

    let data;
    try { data = JSON.parse(raw); } catch { return reply(res, 400, { ok: false, error: 'bad request' }); }
    if (!data || typeof data !== 'object' || !ID_PATTERN.test(String(data.id || '')) || !KINDS[data.kind]) {
      return reply(res, 400, { ok: false, error: 'bad request' });
    }
    // Only the id, the kind and (for a summary) two whole numbers are ever used. Anything else is ignored.
    const { id, kind } = data;
    const whole = (n) => Number.isInteger(n) && n >= 0 && n <= 100000;
    if (kind === 'summary' && !(whole(data.count) && whole(data.waiting))) return reply(res, 400, { ok: false, error: 'bad request' });

    if (seen.has(id)) return reply(res, 200, { ok: true, duplicate: true });

    const d = new Date(now());
    const when = d.toLocaleString('en-GB', { timeZone: 'Asia/Kathmandu', day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false }) + ' (Nepal time)';
    const link = env.DASHBOARD_URL ? String(env.DASHBOARD_URL) : '';
    const isSummary = kind === 'summary';
    const lead = isSummary
      ? `Daily summary for the Lawgical website.\n\nRequests in the last 24 hours: ${data.count}\nRequests still waiting for an alert: ${data.waiting}`
      : `New ${KINDS[kind]} on the Lawgical website.`;
    const text = `${lead}\n\nReference: ${id}\nReceived: ${when}\n${link ? `\nOpen the requests: ${link}\n` : ''}\nThe details are not included in this email. Please read them in the requests list.`;
    const html = `<p>${escapeHtml(lead).replace(/\n\n/g, '</p><p>').replace(/\n/g, '<br>')}</p><p>Reference: <b>${escapeHtml(id)}</b><br>Received: ${escapeHtml(when)}</p>${link ? `<p><a href="${escapeHtml(link)}">Open the requests</a></p>` : ''}<p>The details are not included in this email. Please read them in the requests list.</p>`;

    try {
      await getTransport(env).sendMail({
        from: `"Lawgical website" <${env.GMAIL_USER}>`,
        to: env.ALERT_TO,                         // fixed by the owner, never taken from the call
        subject: `Lawgical website: new ${KINDS[kind]}`,
        text, html,
      });
    } catch (e) {
      console.error('Email failed:', e && e.code ? e.code : 'error');   // never log the password or the message
      return reply(res, 502, { ok: false, error: 'email failed' });      // the website will try again later
    }
    seen.add(id);
    return reply(res, 200, { ok: true });
  };
}

module.exports = { createHandler, makeSeen, MAX_BODY_BYTES };
