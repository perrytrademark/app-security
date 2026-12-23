# Checklist

For each item: how it breaks → what to look for → what right looks like. Live tests marked (OK) need the user's permission first.

## Access

1. **Open admin.** Admin pages, APIs, server actions, cron routes reachable logged out or as a normal user. → List every route and its guard; look for hiding in the UI only. → Role check on the server in every handler. 401/403 with no data in the body.
2. **Someone else's data (IDOR).** Change an ID in URL, query or body. → Lookups by ID with no owner/tenant condition; check read, update, delete, export, file download and nested records. → Ownership in the query itself (`where id = ? and user_id = ?`), policy or RLS. UUIDs are not a permission check. (OK) Test with two accounts.
3. **Self-made admin (mass assignment).** Extra fields such as `role`, `is_admin`, `user_id`, `credits` in signup/profile requests. → Whole request body passed to create/update. → Allowlist of fields.
4. **Guessing logins.** Unlimited tries on login, OTP, reset, magic link, coupon codes. → Rate limits per account and per IP, stored where users can't reset them, not based on a spoofable `X-Forwarded-For`. → 429 after a few tries; short-lived single-use codes. Same answer whether or not the email exists.
5. **Sessions.** → Cookies `HttpOnly`, `Secure`, `SameSite`; JWT signature, expiry and algorithm verified (not just decoded); logout and password reset end sessions; passwords hashed with bcrypt/argon2/scrypt; reset links not built from the request's Host header.
6. **CSRF.** Another site submits a form with the user's cookies. → Cookie-authenticated POST/PUT/DELETE without SameSite, token or Origin check; GET routes that change state.

## Money

7. **Edited price.** → Any amount, discount, shipping, currency or total read from the client. → Client sends product ID and quantity; server computes the rest.
8. **Odd quantities.** `-1`, `0`, `1.5`, huge numbers; for bookings: check-out before check-in, past dates, negative guests, more guests than allowed. → Integer with min and max on the server.
9. **Fake payment.** → Order marked paid by the success page or by a client call; webhook without signature check. → Signed webhook, amount/currency/order matched, event handled once.
10. **Coupon or stock used many times.** → "Read, check, then write" with no lock. → Unique constraint or conditional update inside a transaction. Same for double bookings, credits, gift cards, refunds.

## Secrets

11. **Keys in the client.** → `sk_`, `service_role`, `sb_secret_`, SMTP or AI keys in bundles, public env vars, APK/IPA. → Server only. Browser-required keys restricted by domain/app and API.
12. **Keys in Git.** → Tracked `.env`, history, `.env.example` with real values, seed files with real passwords. → Rotate first, then clean up.
13. **Files served by mistake.** → `/.env`, `/.git/`, SQL dumps, logs, backups, source maps, directory listings.

## Input

14. **XSS.** Script in a name, comment, review, SVG, or Markdown; also shown in admin and emails. → `dangerouslySetInnerHTML`, `set:html`, `{!! !!}`, `innerHTML`, `javascript:` links, JSON printed inside `<script>`. → Framework escaping; sanitize where HTML is needed.
15. **SQL injection.** → Strings joined into SQL, including `ORDER BY` columns and search filters. → Bound parameters; allowlist for column names.
16. **Uploads.** → Type trusted from extension or `Content-Type`; original filename kept; no size limit; SVG/HTML served from the main domain. → Check real content and size on the server, random name, storage where nothing executes, re-encode images. Private files behind an auth check or short signed URL.
17. **Server fetches a user's URL (SSRF).** Image proxies, link previews, webhooks, import, PDF from HTML. → Host/protocol controlled by the user. → Domain allowlist; otherwise http(s) only, block private and metadata IPs after DNS resolution and on every redirect.
18. **Command, path, redirect.** → User input in shell commands, file paths (`../`), `unserialize`/`eval`, or redirect targets after login.
19. **AI features.** Prompt injection from the user or from content the AI reads. → Tools that act with more rights than the user, secrets in the prompt, output rendered as HTML or run as SQL/code, no usage cap. → A better prompt is not a fix: limit permissions in code, confirm important actions, treat output as untrusted, cap cost per user.
20. **Public forms.** → Contact, email, SMS, AI or search endpoints with no limit; Turnstile not verified on the server; user input in email headers or as recipient. → Rate limit, server-side verification, fixed recipient.

## Setup

21. **Too much data returned.** → Whole database rows sent to the client (password hash, notes, other people's emails), including props passed to client components.
22. **Errors and debug.** → Debug mode, stack traces, public API docs or dashboards in production.
23. **Headers and HTTPS.** → HTTPS redirect, HSTS, CSP, `nosniff`, `frame-ancestors`. Roll out CSP as Report-Only first: it easily breaks analytics, Stripe and maps. Add HSTS `includeSubDomains` only if every subdomain is on HTTPS.
24. **CORS.** → Any origin echoed back with credentials. `*` on a public file or public API without cookies is fine.
25. **Packages.** → High/critical advisories, missing lock file, names that don't exist on the registry or look like typos (AI invents packages).
26. **Preview and staging.** → Public previews with production keys or data; old subdomains still online; DNS records pointing at deleted services.
27. **CI.** → GitHub Actions with `pull_request_target` running fork code, or issue/PR text inside `run:`.
28. **Operations (ask the user).** → 2FA on GitHub, hosting, DNS/registrar, Stripe, email; ex-collaborators removed; tested backups; spending limits; error alerts; no passwords, tokens or personal data in logs.
