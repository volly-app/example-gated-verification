---
name: volly-gated-verification
description: Add Volly gated-app viewer-token verification to an application so it rejects requests that did not come through Volly's gate. Use when integrating an externally-hosted app with Volly as a "gated app", when asked to verify X-Volly-Jwt tokens, or when a Volly conformance check is failing.
---

# Integrate Volly gated-app verification

The user's app is registered with Volly as a **gated app**: Volly reverse-proxies
viewer traffic to this app's origin and attaches a short-lived, ES256-signed JWT
in the `X-Volly-Jwt` header. The origin (this codebase) is publicly reachable,
so **this verification is the only thing keeping non-Volly traffic out**. Your
job is to make every route reject requests that fail it.

## The contract — implement all four checks

Reject the request (HTTP 401 or 403, your choice) unless ALL hold:

1. **Present** — the `X-Volly-Jwt` header exists. No token → reject. Never
   fail open.
2. **Signed by Volly** — the JWT's ES256 signature verifies against a key in
   Volly's published JWKS: `https://app.volly.so/.well-known/volly-jwks.json`.
   Match by the token header's `kid`. Cache the JWKS for ~5 minutes; refetch on
   an unknown `kid` at most once per request.
3. **For this app** — `aud` equals this app's canonical URL
   (`https://{org}-{app}.volly.so`; ask the user for theirs, it is on the
   project's settings page) and `iss` equals `https://volly.so`. Pin both as
   constants.
4. **Not expired** — `exp` is in the future (≤30s clock-skew tolerance is
   fine). Tokens live 5 minutes and are minted per request; never cache a
   verification result.

On success the payload's `sub`/`email` identify the verified viewer;
`org_id`/`app_id` identify the Volly org and app. Expose them to handlers
(request context/locals) so the app can personalize.

## How to implement

1. **Prefer a maintained JWT library** for the target language when one is
   idiomatic there (`jose` for Node/TS, `PyJWT[crypto]` for Python, `golang-jwt`
   - `MicahParks/keyfunc` for Go, …). Configure it with: JWKS URL above,
     `ES256` only, pinned `iss` and `aud`, no `alg` fallback. If adding a
     dependency is unwelcome, port `verify.mjs` (same directory) — it is a
     complete, dependency-free implementation of the contract using WebCrypto.
2. **Install it as global middleware** — the framework's outermost layer
   (Express `app.use`, Next.js `middleware.ts`, Django middleware, Rails
   `before_action` in `ApplicationController`, a reverse-proxy auth subrequest,
   …). Every route must be covered: pages, API routes, static assets, health
   checks. If the user wants a public health endpoint, make them name it
   explicitly and exempt only that exact path.
3. **Fail closed everywhere**: malformed token, JWKS fetch failure, unknown
   `kid`, wrong `alg` — all reject. Catch exceptions and reject; never let a
   verifier error fall through to serving the page.
4. **Do not add telemetry.** The verification path must make no network calls
   except the JWKS fetch. Do not log token contents (log the failure reason at
   most).

## Verify your work

Volly's dashboard has a **conformance check** (project → settings → "Run
conformance check") that probes the origin with: no token, an expired token, a
wrong-audience token (all must be rejected), and a valid token (must be
accepted, 2xx). The app only starts serving through Volly when all four pass.
Before handing back to the user:

- Confirm a plain `curl https://their-origin/` gets 401/403.
- Confirm the app's routes all sit behind the middleware (grep for routes
  registered outside it).
- Tell the user to run the conformance check to activate the app.

## Common failure modes

- **`valid_token` probe rejected**: the audience constant doesn't match the
  app's canonical URL exactly (scheme, no trailing slash, no port), or the
  JWKS fetch is blocked by egress rules.
- **`no_token` probe accepted**: a route (often `/`, static files, or a
  catch-all 404 handler) is registered before/outside the middleware.
- **`wrong_audience` probe accepted**: the library call skips audience
  validation (e.g. `jwt.decode` without `audience=`, or `jwtVerify` without
  `audience`).
- **`expired_token` probe accepted**: expiry validation disabled
  (`ignoreExpiration`, `verify_exp: false`, …).
