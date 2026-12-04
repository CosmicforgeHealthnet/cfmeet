import { NextResponse, type NextRequest } from "next/server";

import { apiBase } from "@/lib/partner/config";
import { buildCsp } from "@/lib/partner/csp";

/**
 * A fresh CSP nonce per document request. Next.js reads the nonce from the request's
 * Content-Security-Policy header and applies it to its own scripts; the root layout
 * passes it to next-themes (its inline theme script).
 */
export function proxy(request: NextRequest) {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const nonce = btoa(String.fromCharCode(...bytes));
  const base = apiBase();
  const csp = buildCsp({
    nonce,
    dev: process.env.NODE_ENV === "development",
    secure: request.nextUrl.protocol === "https:" || request.headers.get("x-forwarded-proto") === "https",
    apiOrigin: base.ok ? base.origin : null,
  });
  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!_next/static|_next/image|favicon.ico|icon.png|CFLogo.png|CFMeet.png|api/).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
