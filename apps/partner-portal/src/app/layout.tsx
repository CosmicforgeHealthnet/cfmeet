import type { Metadata, Viewport } from "next";
import { Inter } from "next/font/google";
import { headers } from "next/headers";

import { ComingSoon } from "@/components/ComingSoon";
import { Providers } from "@/components/providers/Providers";
import { isPortalEnabled } from "@/lib/partner/config";

import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });

export const metadata: Metadata = {
  title: { default: "CF Meet Partner Portal", template: "%s · CF Meet Partner Portal" },
  description: "Build with CF Meet: API keys, webhooks, logs, usage and go-live for CF Meet partners.",
  referrer: "no-referrer",
  robots: { index: false, follow: false },
  icons: { icon: "/CFLogo.png" },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#ffffff" },
    { media: "(prefers-color-scheme: dark)", color: "#1f1f1f" },
  ],
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Per-request CSP nonce issued by src/proxy.ts (next-themes' inline script carries it).
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  const enabled = isPortalEnabled();
  return (
    <html lang="en" suppressHydrationWarning>
      <body className={`${inter.variable} font-sans`}>
        <Providers nonce={nonce}>{enabled ? children : <ComingSoon />}</Providers>
      </body>
    </html>
  );
}
