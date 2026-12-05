# CF Meet Partner Portal

The standalone console for CF Meet partners at **https://console.cfmeet.com** (ADR 0075).
Partners sign in with their email (one-time code, optional SSO and authenticator app) —
never with a CF Meet app account — and manage workspaces, projects, API keys, webhooks,
logs, usage, end users, apps, team, go-live, settings and support.

The API it calls is the public API Gateway (`api.cfmeet.com`), contract:
`docs/platform/partner-portal-api.md` and
`packages/contracts/platform-developer/http/v1.openapi.json`.

## Run locally

```bash
cd apps/partner-portal
npm install
cp .env.example .env.local      # set NEXT_PUBLIC_PARTNER_PORTAL_ENABLED=true
npm run dev                     # http://localhost:3100
```

Point `NEXT_PUBLIC_PARTNER_API_BASE_URL` at a gateway that allows your origin (CORS), for
example a local gateway on `http://localhost:8080`. The session cookie is `Secure`;
browsers accept Secure cookies on `http://localhost`.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `NEXT_PUBLIC_PARTNER_API_BASE_URL` | `https://api.cfmeet.com` | Gateway origin. HTTPS only (http only on localhost). The browser's CSP `connect-src` allows only this origin and the portal itself. |
| `NEXT_PUBLIC_PARTNER_PORTAL_ENABLED` | off | Exactly `true` turns the portal on. Otherwise every page shows a branded "Coming soon" page and `/api/session/*` answers 404. |

Both are inlined at build time: change them, then redeploy.

## Scripts

| Command | What |
|---|---|
| `npm run dev` | Dev server on port 3100 |
| `npm run build` | Production build (`next build`) |
| `npm run lint` | ESLint (next core-web-vitals + TypeScript) |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` | Node test runner over `tests/*.test.mjs` (contract pinning, session cookie handlers, token storage, fragment token, client) |

## Deploy (Vercel)

* New Vercel project, **Root Directory `apps/partner-portal`**, framework Next.js.
* Domain `console.cfmeet.com`.
* Environment variables above (Production and Preview).
* `vercel.json` skips builds of `main` commits that do not touch this directory.
* The gateway must allow the origin `https://console.cfmeet.com` (CORS) and expose
  `X-Request-Id`, `Retry-After` and `Idempotent-Replayed`.

## Security model

* **Access token** (`cfps_…`, 15 min): JavaScript memory only (`src/lib/partner/token-store.ts`).
  Never in Web Storage, cookies readable by script or URLs (enforced by
  `tests/token-never-persisted.test.mjs`).
* **Refresh token** (`cfpr_…`): handed once to `POST /api/session`, which stores it in an
  `__Host-cfpp_refresh` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`). Only the
  route handlers in `src/app/api/session/**` read it. `POST /api/session/refresh` calls the
  gateway server-side, rotates the cookie and returns only the access token.
  `POST /api/session/sign-out` ends the gateway session and clears the cookie. All three
  require same-origin requests plus the `X-CF-Partner-Portal: 1` header.
* Silent refresh one minute before expiry; refreshes are serialised across tabs with the
  Web Locks API (reusing a refresh token revokes the whole session family).
* One-time secrets (API keys, signing secrets, client secrets, user tokens, recovery
  codes, invitation links) live only in component state and are dropped when their dialog
  closes.
* Invitation tokens are read once from the URL fragment and stripped immediately.
* Strict CSP with a per-request nonce (`src/proxy.ts`), no third-party scripts, fonts or
  frames; HSTS, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `noindex`.

### Vercel build skipping

`vercel.json`'s `ignoreCommand` builds `main` when anything under `apps/partner-portal/`
changed since the project's last **successful** deployment (`VERCEL_GIT_PREVIOUS_SHA`), and
always builds when there is no successful deployment yet (first deploy) or that commit is not
in Vercel's shallow clone. Unrelated repository changes are skipped; other branches are not
built (same as `apps/web`).
