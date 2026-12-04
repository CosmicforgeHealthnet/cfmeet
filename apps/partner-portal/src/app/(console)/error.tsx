"use client";

import { ErrorState } from "@/components/ui/feedback";
import { Page } from "@/components/ui/page";

export default function ConsoleError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <Page>
      <ErrorState error={{ message: "This page hit an unexpected error. Try again; if it keeps happening, contact support.", requestId: error.digest ?? null }} onRetry={reset} compact />
    </Page>
  );
}
