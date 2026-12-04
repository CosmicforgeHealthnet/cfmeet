"use client";

import * as React from "react";

import { AppShell } from "@/components/shell/AppShell";
import { Spinner } from "@/components/ui/primitives";
import { ConsoleProvider } from "@/lib/console";
import { useRequireSession } from "@/lib/session";

export default function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const session = useRequireSession();
  if (session.status !== "signedIn") {
    return (
      <div className="grid min-h-dvh place-items-center" aria-busy="true">
        <Spinner className="size-5" />
      </div>
    );
  }
  return (
    <ConsoleProvider>
      <AppShell>
        <React.Suspense fallback={null}>{children}</React.Suspense>
      </AppShell>
    </ConsoleProvider>
  );
}
