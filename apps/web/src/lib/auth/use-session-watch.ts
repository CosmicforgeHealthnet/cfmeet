"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { accountSession } from "./session";

/**
 * Signed-in shells: when the account session ends (refresh rejected — expired, revoked from
 * another device, password changed — or another tab signed out), return to sign-in.
 * A sign-out started in this tab navigates from its caller.
 */
export function useSessionWatch(): void {
  const router = useRouter();
  useEffect(
    () =>
      accountSession.subscribe((signedIn, change) => {
        if (signedIn) return;
        if (change === "ended" || change === "signed_out_elsewhere") {
          router.replace("/login?reason=session_ended");
        }
      }),
    [router],
  );
}
