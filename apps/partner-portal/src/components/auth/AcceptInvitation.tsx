"use client";

import { CheckCircle2, MailOpen } from "lucide-react";
import { useRouter } from "next/navigation";
import * as React from "react";

import { ErrorState } from "@/components/ui/feedback";
import { Button, Spinner } from "@/components/ui/primitives";
import { takeFragmentToken } from "@/lib/partner/fragment";
import { writePreference } from "@/lib/partner/preferences";
import type { Member } from "@/lib/partner/types";
import { partnerClient, useSession } from "@/lib/session";

import { AuthFlow, AuthShell } from "./AuthFlow";

/**
 * `/invitations/accept#token=cfinv_…`: the token is read once from the fragment and the
 * fragment is stripped immediately. It stays in this component's memory only; if the
 * visitor must sign in first, sign-in happens inline on this page so the token is never
 * written anywhere to survive a redirect.
 */
export function AcceptInvitation() {
  const router = useRouter();
  const session = useSession();
  const tokenRef = React.useRef<string | null | undefined>(undefined);
  const [hasToken, setHasToken] = React.useState<boolean | null>(null);
  const [state, setState] = React.useState<"idle" | "accepting" | "done">("idle");
  const [error, setError] = React.useState<unknown>(null);
  const [member, setMember] = React.useState<Member | null>(null);
  // While the inline sign-in is on screen it stays mounted until it finishes (a new
  // partner must see the one-time starter key before we move on).
  const [signingIn, setSigningIn] = React.useState(false);

  React.useEffect(() => {
    if (tokenRef.current !== undefined) return;
    tokenRef.current = takeFragmentToken(window.location, window.history);
    setHasToken(Boolean(tokenRef.current));
  }, []);

  const accept = React.useCallback(async () => {
    const token = tokenRef.current;
    if (!token) return;
    setState("accepting");
    setError(null);
    try {
      const m = await partnerClient.call<Member>({ operation: "acceptInvitation", body: { token } });
      tokenRef.current = null;
      setMember(m);
      writePreference("workspace", m.organizationId);
      setState("done");
    } catch (err) {
      setError(err);
      setState("idle");
    }
  }, []);

  React.useEffect(() => {
    if (session.status === "signedIn" && hasToken && state === "idle" && !error && !member && !signingIn) void accept();
  }, [session.status, hasToken, state, error, member, signingIn, accept]);

  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (session.status === "signedOut") setSigningIn(true);
  }, [session.status]);

  if (hasToken === null || session.status === "loading") {
    return (
      <AuthShell>
        <div className="flex justify-center py-8">
          <Spinner />
        </div>
      </AuthShell>
    );
  }

  if (!hasToken && !member) {
    return (
      <AuthShell>
        <div className="grid gap-3">
          <h1 className="text-lg font-semibold">This invitation link is incomplete</h1>
          <p className="text-[13px] text-muted-foreground">Open the link from your invitation email again. If you&apos;re signed in, pending invitations to your email are also listed on the Overview page.</p>
          <Button variant="primary" onClick={() => router.replace("/")}>
            Go to the console
          </Button>
        </div>
      </AuthShell>
    );
  }

  if (session.status === "signedOut" || signingIn) {
    return <AuthFlow heading="Sign in to accept your invitation" onSignedIn={() => setSigningIn(false) /* the effect above then accepts */} />;
  }

  return (
    <AuthShell>
      {state === "done" ? (
        <div className="grid gap-4">
          <CheckCircle2 className="size-8 text-success" />
          <div>
            <h1 className="text-lg font-semibold">You&apos;re in</h1>
            <p className="mt-1 text-[13px] text-muted-foreground">You joined the workspace{member ? ` as ${member.role.toLowerCase()}` : ""}.</p>
          </div>
          <Button variant="primary" onClick={() => router.replace("/")}>
            Open the workspace
          </Button>
        </div>
      ) : (
        <div className="grid gap-4">
          <MailOpen className="size-8 text-primary" />
          <h1 className="text-lg font-semibold">Accepting your invitation…</h1>
          {error ? <ErrorState error={error} compact /> : <Spinner />}
          {error ? (
            <Button onClick={() => router.replace("/")} variant="secondary">
              Go to the console
            </Button>
          ) : null}
        </div>
      )}
    </AuthShell>
  );
}
