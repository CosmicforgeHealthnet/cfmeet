"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient, type QueryKey, type UseQueryResult } from "@tanstack/react-query";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import * as React from "react";

import type { RequestSpec } from "@/lib/partner/client";
import { shouldRetryQuery } from "@/lib/partner/presentation";
import { partnerClient } from "@/lib/session";

/** A cache key derived from the request (operation + params + query). */
export function specKey(spec: RequestSpec): QueryKey {
  return [spec.operation, spec.path ?? {}, spec.query ?? {}];
}

/**
 * A read through the gateway. `poll` (ms) refetches while the tab is visible only
 * (react-query pauses intervals in background tabs).
 */
export function useApi<T>(spec: RequestSpec | null, opts: { poll?: number | false; enabled?: boolean; keepPrevious?: boolean } = {}): UseQueryResult<T, unknown> {
  return useQuery<T, unknown, T, QueryKey>({
    queryKey: spec ? specKey(spec) : ["disabled"],
    queryFn: () => partnerClient.call<T>(spec as RequestSpec),
    enabled: Boolean(spec) && opts.enabled !== false,
    refetchInterval: opts.poll || false,
    refetchIntervalInBackground: false,
    retry: (count, error) => shouldRetryQuery(count, error),
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}

/** A mutation; on success invalidates the given operations' caches. */
export function useApiMutation<TVars, TResult = unknown>(
  build: (vars: TVars) => RequestSpec,
  opts: { invalidate?: string[]; onSuccess?: (result: TResult, vars: TVars) => void } = {},
) {
  const qc = useQueryClient();
  return useMutation<TResult, unknown, TVars>({
    mutationFn: (vars) => partnerClient.call<TResult>(build(vars)),
    onSuccess: (result, vars) => {
      for (const op of opts.invalidate ?? []) void qc.invalidateQueries({ queryKey: [op] });
      opts.onSuccess?.(result, vars);
    },
  });
}

/** Filters and tabs kept in the URL (shareable, survive reloads). */
export function useUrlState() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const get = React.useCallback((name: string) => params.get(name), [params]);
  const set = React.useCallback(
    (values: Record<string, string | null | undefined>) => {
      const next = new URLSearchParams(params.toString());
      for (const [k, v] of Object.entries(values)) {
        if (v == null || v === "") next.delete(k);
        else next.set(k, v);
      }
      const qs = next.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
    },
    [params, router, pathname],
  );
  return { get, set, params };
}

/** Whether the document is visible (polling toggles, "live" badges). */
export function useVisible(): boolean {
  const [visible, setVisible] = React.useState(true);
  React.useEffect(() => {
    const on = () => setVisible(document.visibilityState === "visible");
    on();
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return visible;
}

/** Downloads a Blob as a file (usage export). */
export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
