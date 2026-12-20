"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { accountSession } from "@/lib/auth/session";
import { storageStore } from "@/store";

export default function QueryProvider({
  children,
}: {
  children: React.ReactNode;
}) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 60 * 1000,
            retry: 1,
          },
        },
      })
  );

  useEffect(() => accountSession.subscribe((signedIn, change) => {
    // Drop account data both when a session ends and when a sign-in replaces it.
    queryClient.clear();
    if (!signedIn || change === "signed_in_elsewhere") storageStore.clearUser();
  }), [queryClient]);

  return (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
}
