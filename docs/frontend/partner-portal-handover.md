# CF Meet Partner Portal — frontend handover

**App:** `apps/partner-portal` (Next.js 16.4.6, React 19.2.3, Tailwind 4, radix-ui, lucide,
TanStack Query) → **https://console.cfmeet.com** (Vercel, root directory `apps/partner-portal`).
**Decision record:** ADR 0075. **API contract:** `docs/platform/partner-portal-api.md`
and `packages/contracts/platform-developer/http/v1.openapi.json` (1.11+).
Run / env / deploy: `apps/partner-portal/README.md`.

It replaces the old "Developers" console that lived inside the CF Meet web app
(`apps/web/src/app/developers`, removed). `apps/web` now redirects `/developers/*` and
`/dashboard/developers` to `https://console.cfmeet.com/*`; the portal maps the old page
names (`/credentials`, `/members`, `/workspace`, `/audit`) to its own.

## Where things are

| Path | What |
|---|---|
| `src/lib/partner/operations.ts` | Every gateway operation the portal calls (operationId → method + path). Add an operation here first; `tests/contract.test.mjs` pins it to the OpenAPI. `PENDING_CONTRACT_OPERATIONS` lists operations called before the OpenAPI has them (reported, not failed). Currently empty. |
| `src/lib/partner/client.ts` | Fetch client: bearer for session operations, none for anonymous ones, one refresh on 401 then redirect to `/sign-in`, `credentials: "omit"`, `redirect: "error"`. `listOf()` reads `{ items }` (and tolerates `{ data }`). |
| `src/lib/partner/token-store.ts` | In-memory access token, silent refresh, cross-tab lock, `establish()` hands the refresh token to the cookie handler. |
| `src/lib/partner/session-handlers.ts` + `src/app/api/session/**` | The only code that sees the refresh token (httpOnly `__Host-` cookie). |
| `src/lib/session.tsx`, `src/lib/console.tsx` | React contexts: session/account; workspace → project → environment selection and the Sandbox/Production switch (Production locked until the production environment is APPROVED/LIVE). |
| `src/lib/partner/permissions.ts` | Role table mirroring `services/developer-platform/src/domain/rbac.rs` — hides controls only; the server decides. |
| `src/components/shell/*` | Sidebar, top bar (workspace/project switcher, environment switch, Ctrl/⌘+K command menu, notifications bell, theme, account menu), status banner. |
| `src/components/pages/*` | One file per area; `src/app/(console)/**/page.tsx` are thin wrappers. |
| `src/components/auth/*` | Sign-in (email code → profile / MFA → starter key once), SSO callback, invitation accept. |
| `src/components/ui/*` | Small design system: primitives, dialogs/drawers/menus, toasts, empty/error states (with request ID), sortable `DataTable`, SVG chart. |

## Pages

Overview (health tiles, 24 h chart, getting-started checklist, recent errors with fixes,
pending invitations, go-live status; polls every 10 s), Projects (+ detail: environments,
scopes, limits), API keys (create/rotate/revoke/suspend/limits, unused 30+ days, staff-issued
key reveal), Webhooks (subscriptions, health, test, deliveries + attempts, replay, rotate
secret), Logs (filters in the URL, live every 5 s with pause, detail drawer with related
deliveries), Usage (series, by endpoint, metered totals, limits/warnings, CSV export),
Users (end users + Sandbox test token), Apps (manifest, client secret once, submit, installs,
test accounts), Team (members, invitations with email state + copy link, resend, revoke,
roles, transfer, leave), Go live (prechecks, application, timeline, NEEDS_INFO reply,
withdraw, activate), Settings (workspace, key policy, support contacts, alert rules,
SSO + domains, security policy, allowed websites, push keys), Support (tickets, thread,
status, changelog), Account, Account › Security (sessions, events, authenticator app +
recovery codes), Alerts, Docs (TypeScript / Dart / curl quickstarts).

## Conventions

* Every list: sortable table, filters/tabs in the URL (`useUrlState`), skeleton, empty state
  that says what to do next, `ErrorState` showing the request ID.
* Mutations use `useApiMutation(build, { invalidate: [operationIds] })`; creates send a fresh
  `Idempotency-Key` that is kept while the dialog is open (retries replay, not duplicate).
* One-time secrets only through `SecretOnceDialog` (must tick "I have stored it").
* Colour: one action colour (`primary`), status colours only for state. Chart series
  colours are `--series-*` tokens, validated for light and dark.
* No `localStorage`/`sessionStorage` outside `src/lib/partner/preferences.ts` (IDs only).

## Tests and checks

`npm test` (node test runner), `npm run lint`, `npm run typecheck`, `npm run build`.
CI: there is no workflow for this app yet; add one mirroring `.github/workflows/frontend.yml`
(paths `apps/partner-portal/**`, `packages/contracts/**`). `.github/workflows/frontend.yml`
still runs the deleted `apps/web/tests/developer-portal.test.mjs` and watches `rbac.rs`;
those lines must be removed.

## Known gaps / follow-ups

* No `GET /v1/environments/{id}/credentials` in the OpenAPI (the readable contract §5 calls
  it "existing"); the API keys page lists keys per service account instead.
* `PartnerAccount` has no MFA flag; Security infers "on" from the latest
  `MFA_ENABLED`/`MFA_DISABLED` security event. A boolean on the account would be better.
* `requireMfa` enforcement screen (member without TOTP asked to set it up) depends on the
  error code the gateway returns; the portal shows the generic error today.
* Trusted Types are not enforced yet (apps/web does); add `require-trusted-types-for` once
  verified with Next's policies.
* Request-log status filter is an exact code (contract); "errors only" filters loaded rows
  client-side.
