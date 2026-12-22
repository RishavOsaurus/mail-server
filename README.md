# lawgical-mail

A tiny function that emails the firm a short alert when the Lawgical website saves a new request.
It is meant to be public: the code holds no secrets. Every secret lives in Vercel's Environment Variables.

## What it accepts
One call: `POST /api/send` with a body like `{"id":"req_0123456789","kind":"callback"}`.
- `kind` is `callback` or `appointment`. Nothing else is read from the call.
- The call must carry `x-lawgical-timestamp` and `x-lawgical-signature`
  (HMAC-SHA256 of `"<timestamp>.<body>"` with `SHARED_SECRET`, in hex). Calls older than 2 minutes are refused.
- The recipient, sender, subject and layout are fixed here and in the settings. The call cannot change them.
- The email holds only a reference id and a link. No client details are ever sent.

## Settings (Vercel > Project > Settings > Environment Variables)
See `.env.example` for the names: `GMAIL_USER`, `GMAIL_APP_PASSWORD`, `SHARED_SECRET`, `ALERT_TO`, `DASHBOARD_URL`.
Never commit real values. To rotate a secret, change it in Vercel and in the website's Cloudflare settings, then redeploy.

## Test locally (no real credentials needed)
    npm install
    npm test

## Try a real call after deploying
    SHARED_SECRET=... node scripts/sign-and-call.js https://YOUR-PROJECT.vercel.app/api/send callback
