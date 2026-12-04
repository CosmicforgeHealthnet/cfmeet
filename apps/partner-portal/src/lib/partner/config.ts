/**
 * Partner Portal configuration.
 *
 * NEXT_PUBLIC_PARTNER_API_BASE_URL — the public API Gateway origin (default
 * https://api.cfmeet.com). HTTPS only; plain http only for a loopback host (local runs).
 * NEXT_PUBLIC_PARTNER_PORTAL_ENABLED — exactly "true" turns the portal on; anything else
 * shows the "Coming soon" page and the session route handlers answer 404.
 *
 * Pure module (node tests load it with --experimental-strip-types).
 */

export const DEFAULT_API_BASE_URL = "https://api.cfmeet.com";
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export type ApiBase = { ok: true; baseUrl: string; origin: string } | { ok: false; reason: "INVALID" | "INSECURE" | "LEGACY_API" };

export function resolveApiBase(raw: string | undefined | null): ApiBase {
  const value = (raw ?? "").trim() || DEFAULT_API_BASE_URL;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { ok: false, reason: "INVALID" };
  }
  if (url.username || url.password || url.search || url.hash) return { ok: false, reason: "INVALID" };
  const loopback = LOOPBACK.has(url.hostname);
  if (url.protocol !== "https:" && !(loopback && url.protocol === "http:")) return { ok: false, reason: "INSECURE" };
  const path = url.pathname.replace(/\/+$/, "");
  // The legacy meeting-service API (`…/api/v1`) is never the gateway.
  if (/^\/api(\/|$)/.test(path)) return { ok: false, reason: "LEGACY_API" };
  return { ok: true, baseUrl: `${url.origin}${path}`, origin: url.origin };
}

export function portalEnabled(raw: string | undefined | null): boolean {
  return (raw ?? "").trim().toLowerCase() === "true";
}

/** NEXT_PUBLIC_* values are inlined at build time: literal property names only. */
export function apiBase(): ApiBase {
  return resolveApiBase(process.env.NEXT_PUBLIC_PARTNER_API_BASE_URL);
}

export function isPortalEnabled(): boolean {
  return portalEnabled(process.env.NEXT_PUBLIC_PARTNER_PORTAL_ENABLED);
}

export const API_BASE_REASONS: Record<"INVALID" | "INSECURE" | "LEGACY_API", string> = {
  INVALID: "NEXT_PUBLIC_PARTNER_API_BASE_URL is not a valid origin URL.",
  INSECURE: "NEXT_PUBLIC_PARTNER_API_BASE_URL must use HTTPS.",
  LEGACY_API: "NEXT_PUBLIC_PARTNER_API_BASE_URL points at the legacy meeting-service API, not the API Gateway.",
};

export const PORTAL_ORIGIN = "https://console.cfmeet.com";
