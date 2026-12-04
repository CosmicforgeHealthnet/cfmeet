"use client";

import { usePathname, useRouter } from "next/navigation";
import * as React from "react";

import { createPartnerClient, type PartnerClient } from "@/lib/partner/client";
import { apiBase } from "@/lib/partner/config";
import { createSessionManager, type FullSession } from "@/lib/partner/token-store";
import type { PartnerAccount } from "@/lib/partner/types";

/** One manager per tab: the access token lives only in its closure. */
const manager = createSessionManager({});
const base = apiBase();

let redirecting = false;
function goToSignIn() {
  if (redirecting || typeof window === "undefined") return;
  if (window.location.pathname.startsWith("/sign-in")) return;
  redirecting = true;
  const next = `${window.location.pathname}${window.location.search}`;
  // A full navigation on purpose: it drops every in-memory cache of the ended session.
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  window.location.assign(`/sign-in?next=${encodeURIComponent(next)}`);
}

export const partnerClient: PartnerClient = createPartnerClient({
  baseUrl: base.ok ? base.baseUrl : null,
  getAccessToken: manager.getAccessToken,
  refresh: manager.refresh,
  onUnauthenticated: goToSignIn,
});

type Status = "loading" | "signedIn" | "signedOut";

type SessionValue = {
  status: Status;
  account: PartnerAccount | null;
  client: PartnerClient;
  sessionId: string | null;
  /** After sign-in / sign-up: store the session and load the account. */
  establish: (session: FullSession, account?: PartnerAccount) => Promise<void>;
  signOut: () => Promise<void>;
  reloadAccount: () => Promise<void>;
  setAccount: (a: PartnerAccount) => void;
};

const SessionContext = React.createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = React.useState<Status>("loading");
  const [account, setAccount] = React.useState<PartnerAccount | null>(null);
  const [sessionId, setSessionId] = React.useState<string | null>(manager.getSession()?.sessionId ?? null);

  const reloadAccount = React.useCallback(async () => {
    const a = await partnerClient.call<PartnerAccount>({ operation: "getPartnerAccount" });
    setAccount(a);
  }, []);

  React.useEffect(() => {
    const unsubscribe = manager.subscribe((s) => {
      setSessionId(s?.sessionId ?? null);
      if (!s) setStatus("signedOut");
    });
    let cancelled = false;
    (async () => {
      const token = manager.getAccessToken() ?? (await manager.refresh());
      if (cancelled) return;
      if (!token) {
        setStatus("signedOut");
        return;
      }
      try {
        const a = await partnerClient.call<PartnerAccount>({ operation: "getPartnerAccount" });
        if (cancelled) return;
        setAccount(a);
        setStatus("signedIn");
      } catch {
        if (!cancelled) setStatus(manager.getAccessToken() ? "signedIn" : "signedOut");
      }
    })();
    return () => {
      cancelled = true;
      unsubscribe();
    };
  }, []);

  const establish = React.useCallback(async (session: FullSession, acc?: PartnerAccount) => {
    await manager.establish(session);
    if (acc) setAccount(acc);
    else setAccount(await partnerClient.call<PartnerAccount>({ operation: "getPartnerAccount" }));
    setStatus("signedIn");
  }, []);

  const signOut = React.useCallback(async () => {
    await manager.signOut();
    setAccount(null);
    setStatus("signedOut");
  }, []);

  const value = React.useMemo<SessionValue>(
    () => ({ status, account, client: partnerClient, sessionId, establish, signOut, reloadAccount, setAccount }),
    [status, account, sessionId, establish, signOut, reloadAccount],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const ctx = React.useContext(SessionContext);
  if (!ctx) throw new Error("useSession outside SessionProvider");
  return ctx;
}

/** Signed-in area guard: redirects to /sign-in?next=… when there is no session. */
export function useRequireSession() {
  const session = useSession();
  const router = useRouter();
  const pathname = usePathname();
  React.useEffect(() => {
    if (session.status === "signedOut") router.replace(`/sign-in?next=${encodeURIComponent(pathname)}`);
  }, [session.status, router, pathname]);
  return session;
}
