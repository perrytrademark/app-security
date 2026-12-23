# Per-stack traps

Read only what the project uses. Defaults change between versions: check the installed version and its docs before calling something a finding.

## Supabase

- Every table reachable with the anon key needs RLS **and** correct policies. RLS on without policies denies everything, which is safe.
- `USING (true)` or `auth.uid() IS NOT NULL` on private data: every user reads everything.
- UPDATE without `WITH CHECK` reuses `USING` for the new row. That stops giving a row away when `USING` checks the owner, but doesn't protect columns: a user can set their own `role`, `credits`, `plan`. Use column grants, a trigger, or a separate table.
- INSERT needs `WITH CHECK` tying the row to the user or tenant. Tenant tables: check membership, not just a tenant ID the client sent.
- Never authorize from `user_metadata` (the user edits it). Use `app_metadata` or a roles table.
- `SECURITY DEFINER` functions in an exposed schema can be called as RPC and bypass RLS: revoke EXECUTE from `public`, `anon`, `authenticated` unless intended, check `auth.uid()` inside, set `search_path = ''`.
- Views bypass RLS unless `security_invoker = true`. Materialized views have no RLS.
- A simple view can also be **written** through, and default grants give `anon` INSERT/UPDATE/DELETE on it: anyone can then edit the table behind it. For a public view: `REVOKE ALL ... FROM anon, authenticated`, then `GRANT SELECT`.
- Storage: private buckets for private files, policies on `storage.objects`. Realtime and Edge Functions need their own auth; look for `verify_jwt = false`.
- Server code: `getUser()` or `getClaims()` to trust an identity, not `getSession()`.
- The `service_role`/`sb_secret_` client bypasses RLS: every use needs its own permission check.

## Next.js / Vercel

- `middleware.ts` / `proxy.ts` is not enough by itself. Check auth again in route handlers, server actions and data access.
- Every exported function in a `'use server'` file is a public POST endpoint. Validate input, authenticate, check ownership.
- Props to client components are public. Use `server-only` in data modules.
- User-specific responses must not land in a shared cache (static rendering, `use cache`, `unstable_cache`, CDN headers).
- `images.remotePatterns` with `**` turns the optimizer into an open proxy.
- Cron routes check `CRON_SECRET` (and fail when it is unset). Preview deployments: protection on, test keys.
- Keep Next/React patched: they have had critical middleware-bypass and server-component code-execution bugs.
- Prisma: `$queryRawUnsafe`, or `req.body` passed straight into `where`/`data`.

## Astro

- `set:html` and Markdown/CMS HTML from people we don't fully trust. `PUBLIC_` variables.
- Astro Actions and `src/pages/api` endpoints are public: check auth inside each. Keep `security.checkOrigin` on.
- Pages that need login must not be prerendered.
- Fully static site: focus on secrets, headers, forms, packages, and the host account.

## Laravel / Filament

- `APP_DEBUG=false`, `APP_ENV=production`, web root is `public/`. A leaked `APP_KEY` is critical: rotate it.
- `$request->all()` with `$guarded = []`, `forceFill`, `Model::unguard()`. Use `validated()`.
- Route model binding finds the record but doesn't authorize it: need `authorize()`, a policy or a scoped query.
- `DB::raw`, `whereRaw`, `orderByRaw`, `selectRaw` with input; `{!! !!}`; CSRF exceptions; `trustProxies('*')` when the origin is reachable directly.
- Telescope, Horizon, Pulse and Debugbar closed in production. Private files not on the `public` disk.
- Livewire: public properties and public methods can be called and changed from the browser. Use `#[Locked]` and authorize in every action.
- Filament: `canAccessPanel()` checks a real role, not `return true`. **A model without a policy is open to everyone in the panel.** Hidden buttons are not authorization: custom actions, bulk actions, pages, widgets, relation managers, exports and imports need their own checks.
- Filament tenancy: check queries and select/relationship options outside the automatic tenant scope.

## Cloudflare

- Secrets via `wrangler secret`, not `vars` in `wrangler.*`. `.dev.vars` not in Git.
- WAF, Access and rate limits on the custom domain don't protect `*.workers.dev`, preview URLs or `r2.dev`: disable those or check inside the Worker. If using Access, validate its JWT.
- The origin server should accept traffic only from Cloudflare (tunnel, authenticated pulls, IP allowlist).
- D1: `prepare(...).bind(...)`, no joined strings. R2: check permission before returning an object; user-controlled keys must stay in the user's prefix.
- No per-user data in global variables: isolates are shared between requests. Don't cache personal responses.
- Turnstile token verified with siteverify on the server, every time. Client IP from `CF-Connecting-IP`.

## Stripe

- Verify the signature on the **raw** body. Store the event ID with a unique constraint; repeated or out-of-order events must be harmless.
- `checkout.session.completed` doesn't always mean paid: check `payment_status`, and handle `checkout.session.async_payment_succeeded` for delayed methods.
- Prices from Stripe Price IDs or our database. Metadata set on the server. Success URL grants nothing.
- Customer portal and invoices: the customer ID comes from the logged-in user, not the request.
- Restricted keys where possible; separate live and test webhook secrets.

## Flutter / mobile

- Everything in the app can be extracted: Dart strings, `--dart-define`, bundled `.env`, `google-services.json`. Real secrets go behind our server.
- Tokens in `flutter_secure_storage`, not `SharedPreferences`.
- Firebase: Firestore, Realtime Database and Storage rules check ownership and allowed fields; no `if true`, and `request.auth != null` alone isn't enough for private data. Subcollections need their own rules. App Check helps but doesn't replace rules.
- In-app purchases verified on the server. Deep links validated and never trusted as login.
- No cleartext HTTP, no `badCertificateCallback` returning true, no JavaScript bridge in WebViews that load outside content. Signing keystore not in Git.
