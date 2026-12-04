"use client";

import Link from "next/link";
import * as React from "react";

import { ErrorState } from "@/components/ui/feedback";
import { Spinner } from "@/components/ui/primitives";
import type { SignInResult } from "@/lib/partner/types";
import { partnerClient } from "@/lib/session";

import { AuthFlow, AuthShell } from "./AuthFlow";

/**
 * The identity provider returns here with `?state=…&code=…`. Both are read once, removed
 * from the address bar, and posted to /v1/partner-auth/sso/complete. The answer is
 * handled like an email-code verification (signed in, profile, or two-step).
 */
export function SsoCallback() {
  const [result, setResult] = React.useState<SignInResult | null>(null);
  const [error, setError] = React.useState<unknown>(null);
  const started = React.useRef(false);

  React.useEffect(() => {
    if (started.current) return;
    started.current = true;
    const params = new URLSearchParams(window.location.search);
    const state = params.get("state");
    const code = params.get("code");
    const idpError = params.get("error");
    window.history.replaceState(null, "", window.location.pathname);
    if (idpError || !state || !code) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setError({ status: 400, code: "SSO_FAILED", message: idpError ? "Your identity provider did not complete the sign-in." : "The sign-in link is incomplete. Start again." });
      return;
    }
    partnerClient
      .call<SignInResult>({ operation: "partnerCompleteSso", body: { state, code } })
      .then(setResult)
      .catch(setError);
  }, []);

  if (result) return <AuthFlow initial={result} />;
  return (
    <AuthShell>
      {error ? (
        <div className="grid gap-4">
          <h1 className="text-lg font-semibold">Single sign-on didn&apos;t finish</h1>
          <ErrorState error={error} compact />
          <Link href="/sign-in" className="text-[13px] text-primary hover:underline">
            Back to sign in
          </Link>
        </div>
      ) : (
        <div className="flex items-center gap-3 py-6" aria-busy="true">
          <Spinner />
          <p className="text-[13px] text-muted-foreground">Signing you in…</p>
        </div>
      )}
    </AuthShell>
  );
}
