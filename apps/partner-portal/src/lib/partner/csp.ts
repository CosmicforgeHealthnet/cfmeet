/**
 * Content Security Policy and security headers of the Partner Portal.
 *
 * - Scripts: this origin's bundles and inline scripts carrying the per-request nonce
 *   (src/proxy.ts); `'strict-dynamic'` lets those load their chunks. No 'unsafe-inline'
 *   and no 'unsafe-eval' outside `next dev`.
 * - Network: this origin (session route handlers) and the API Gateway origin only.
 * - No third-party scripts, fonts (next/font self-hosts Inter), frames or plugins.
 *
 * Pure module.
 */

export type CspOptions = { nonce: string; dev: boolean; secure: boolean; apiOrigin: string | null };

export function buildCsp(o: CspOptions): string {
  if (!/^[A-Za-z0-9+/=_-]{16,}$/.test(o.nonce)) throw new Error("a CSP nonce must be a random base64 value");
  const connect = ["'self'"].concat(o.apiOrigin ? [o.apiOrigin] : []).concat(o.dev ? ["ws:"] : []);
  const directives: Record<string, string[]> = {
    "default-src": ["'self'"],
    "script-src": ["'self'", `'nonce-${o.nonce}'`, "'strict-dynamic'"].concat(o.dev ? ["'unsafe-eval'"] : []),
    "style-src": ["'self'", "'unsafe-inline'"],
    "img-src": ["'self'", "data:", "blob:"],
    "font-src": ["'self'"],
    "connect-src": connect,
    "worker-src": ["'self'"],
    "manifest-src": ["'self'"],
    "frame-src": ["'none'"],
    "object-src": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'none'"],
  };
  if (!o.dev && o.secure) directives["upgrade-insecure-requests"] = [];
  return Object.entries(directives)
    .map(([k, v]) => (v.length ? `${k} ${v.join(" ")}` : k))
    .join("; ");
}

export const SECURITY_HEADERS: { key: string; value: string }[] = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), display-capture=(), interest-cohort=()",
  },
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
  { key: "X-Robots-Tag", value: "noindex, nofollow" },
];
