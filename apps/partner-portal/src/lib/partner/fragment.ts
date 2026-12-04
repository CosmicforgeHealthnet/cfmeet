/**
 * Invitation links carry the one-time token in the URL fragment
 * (`/invitations/accept#token=cfinv_…`): fragments are never sent to a server, logged by
 * a proxy, or put in a Referer. The page reads it ONCE and strips it from the address
 * bar (history.replaceState) before anything else runs, so it does not survive in
 * history, bookmarks or screenshots.
 *
 * Pure module.
 */

const INVITATION_TOKEN = /^cfinv_[A-Za-z0-9_-]{43}$/;

export function parseFragmentToken(hash: string | null | undefined): string | null {
  const raw = (hash ?? "").replace(/^#/, "");
  if (!raw) return null;
  const params = new URLSearchParams(raw);
  const token = params.get("token");
  return token && INVITATION_TOKEN.test(token) ? token : null;
}

type LocationLike = { hash: string; pathname: string; search: string };
type HistoryLike = { replaceState(data: unknown, unused: string, url?: string | URL | null): void; state?: unknown };

/** Reads the token from the fragment and removes the whole fragment from the URL. */
export function takeFragmentToken(location: LocationLike, history: HistoryLike): string | null {
  const token = parseFragmentToken(location.hash);
  if (location.hash) history.replaceState(history.state ?? null, "", `${location.pathname}${location.search}`);
  return token;
}

/** A same-origin, path-only return target (`/projects?x=1`); anything else -> "/". */
export function safeNext(value: string | null | undefined): string {
  const v = (value ?? "").trim();
  if (!v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\") || /[\r\n]/.test(v)) return "/";
  if (v.startsWith("/sign-in") || v.startsWith("/api/")) return "/";
  return v;
}
