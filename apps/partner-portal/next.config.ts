import type { NextConfig } from "next";

import { SECURITY_HEADERS } from "./src/lib/partner/csp";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  async headers() {
    return [
      { source: "/:path*", headers: SECURITY_HEADERS },
      // Session handlers: never cached, never framed, JSON only.
      { source: "/api/:path*", headers: [{ key: "Cache-Control", value: "no-store" }, { key: "Content-Security-Policy", value: "default-src 'none'; frame-ancestors 'none'" }] },
    ];
  },
  // Old console links from the CF Meet app land on the same paths here.
  async redirects() {
    return [
      { source: "/developers", destination: "/", permanent: false },
      { source: "/developers/:path*", destination: "/:path*", permanent: false },
      // Old console page names (apps/web /developers/*) -> Partner Portal pages.
      { source: "/credentials", destination: "/keys", permanent: false },
      { source: "/members", destination: "/team", permanent: false },
      { source: "/workspace", destination: "/settings", permanent: false },
      { source: "/audit", destination: "/logs", permanent: false },
      { source: "/dashboard/developers", destination: "/", permanent: false },
    ];
  },
};

export default nextConfig;
