"use client";

import { useInfiniteQuery } from "@tanstack/react-query";
import { Pause, Play, ScrollText, X } from "lucide-react";
import Link from "next/link";
import * as React from "react";

import { CopyButton, EmptyState, ErrorState, TableSkeleton } from "@/components/ui/feedback";
import { Drawer } from "@/components/ui/overlays";
import { EnvBadge, Page, PageHeader, RequireEnvironment, Toolbar } from "@/components/ui/page";
import { Badge, Button, Card, DefinitionList, Input, Mono, Select, Spinner, Switch } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useApi, useUrlState, useVisible } from "@/lib/hooks";
import { listOf } from "@/lib/partner/client";
import { formatMs, formatTimestamp, httpTone, statusTone } from "@/lib/partner/presentation";
import type { DataPage, Environment, RequestLogDetail, RequestLogEntry } from "@/lib/partner/types";
import { partnerClient } from "@/lib/session";

const RANGES: Record<string, number> = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 };

export function LogsPage() {
  return <RequireEnvironment>{({ environment }) => <Logs environment={environment} />}</RequireEnvironment>;
}

function Logs({ environment }: { environment: Environment }) {
  const url = useUrlState();
  const visible = useVisible();
  const [paused, setPaused] = React.useState(false);
  const status = url.get("status");
  const method = url.get("method");
  const credentialId = url.get("key");
  const operation = url.get("operation");
  const range = url.get("range") ?? "24h";
  const errorsOnly = url.get("errors") === "1";
  const explicitFrom = url.get("from");
  const to = url.get("to");
  const selected = url.get("id");

  const [anchor] = React.useState(() => Date.now());
  const from = explicitFrom ?? new Date(anchor - (RANGES[range] ?? 24) * 3_600_000).toISOString();

  const query = { status: status && /^\d{3}$/.test(status) ? Number(status) : undefined, method: method || undefined, credentialId: credentialId || undefined, operation: operation || undefined, from, to: to || undefined, limit: 100 };
  const logs = useInfiniteQuery({
    queryKey: ["listRequestLogs", { environmentId: environment.id }, query],
    queryFn: ({ pageParam }) =>
      partnerClient.call<DataPage<RequestLogEntry>>({ operation: "listRequestLogs", path: { environmentId: environment.id }, query: { ...query, cursor: pageParam ?? undefined } }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor ?? null,
    // Live tail: newest page every 5 s while visible and not paused (explicit `to` = a fixed window).
    refetchInterval: !paused && visible && !to ? 5000 : false,
    refetchIntervalInBackground: false,
  });

  const rows = React.useMemo(() => {
    const all = (logs.data?.pages ?? []).flatMap((p) => listOf(p));
    return errorsOnly ? all.filter((r) => r.status >= 400) : all;
  }, [logs.data, errorsOnly]);

  const columns: Column<RequestLogEntry>[] = [
    { key: "time", header: "Time", cell: (r) => <span className="whitespace-nowrap tabular text-muted-foreground">{formatTimestamp(r.occurredAt)}</span>, sort: (r) => r.occurredAt },
    { key: "status", header: "Status", cell: (r) => <Badge tone={httpTone(r.status)}>{r.status}</Badge>, sort: (r) => r.status },
    { key: "method", header: "Method", cell: (r) => <Mono>{r.method}</Mono>, sort: (r) => r.method },
    {
      key: "operation",
      header: "Operation",
      cell: (r) => (
        <span className="block max-w-[360px] truncate">
          <Mono>{r.operation}</Mono> <span className="text-muted-foreground">{r.path}</span>
        </span>
      ),
      sort: (r) => r.operation,
    },
    { key: "error", header: "Error", cell: (r) => (r.errorCode ? <Mono className="text-destructive">{r.errorCode}</Mono> : <span className="text-muted-foreground">—</span>), hideOnMobile: true },
    { key: "latency", header: "Latency", cell: (r) => formatMs(r.latencyMs), sort: (r) => r.latencyMs, align: "right" },
    { key: "key", header: "Key", cell: (r) => (r.credentialId ? <Mono className="text-muted-foreground">{r.credentialId.slice(0, 8)}</Mono> : "—"), hideOnMobile: true },
  ];

  const activeFilters = [status && `status ${status}`, method, credentialId && "key", operation, errorsOnly && "errors only", explicitFrom && "custom window"].filter(Boolean);

  return (
    <Page wide>
      <PageHeader
        title="Logs"
        meta={<EnvBadge env={environment} />}
        description="Every API request made with this environment's keys. No bodies, query strings or addresses are stored. Kept 30 days."
        actions={
          <div className="flex items-center gap-2 text-[13px]">
            {!to ? (
              <span className="inline-flex items-center gap-1.5 text-muted-foreground" aria-live="polite">
                {logs.isFetching && !logs.isFetchingNextPage ? <Spinner className="size-3.5" /> : <span className={paused ? "size-2 rounded-full bg-muted-foreground" : "size-2 animate-pulse rounded-full bg-success"} />}
                {paused ? "Paused" : "Live"}
              </span>
            ) : null}
            <Button size="sm" onClick={() => setPaused((p) => !p)} disabled={Boolean(to)} aria-pressed={paused}>
              {paused ? <Play /> : <Pause />} {paused ? "Resume" : "Pause"}
            </Button>
          </div>
        }
      />
      <Card>
        <Toolbar>
          <Select aria-label="Time range" className="w-28" value={explicitFrom ? "custom" : range} onChange={(e) => url.set({ range: e.target.value, from: null, to: null })}>
            {explicitFrom ? <option value="custom">Custom</option> : null}
            <option value="1h">Last hour</option>
            <option value="24h">Last 24 h</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
          </Select>
          <Input aria-label="Status code" placeholder="Status (e.g. 404)" className="w-32" inputMode="numeric" defaultValue={status ?? ""} onBlur={(e) => url.set({ status: e.target.value.trim() || null })} onKeyDown={(e) => e.key === "Enter" && url.set({ status: (e.target as HTMLInputElement).value.trim() || null })} />
          <Select aria-label="Method" className="w-28" value={method ?? ""} onChange={(e) => url.set({ method: e.target.value || null })}>
            <option value="">Any method</option>
            {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
              <option key={m}>{m}</option>
            ))}
          </Select>
          <Input aria-label="Operation" placeholder="Operation" className="w-44" defaultValue={operation ?? ""} onBlur={(e) => url.set({ operation: e.target.value.trim() || null })} onKeyDown={(e) => e.key === "Enter" && url.set({ operation: (e.target as HTMLInputElement).value.trim() || null })} />
          <Input aria-label="Key ID" placeholder="Key ID" className="w-44 font-mono" defaultValue={credentialId ?? ""} onBlur={(e) => url.set({ key: e.target.value.trim() || null })} onKeyDown={(e) => e.key === "Enter" && url.set({ key: (e.target as HTMLInputElement).value.trim() || null })} />
          <label className="ml-1 inline-flex items-center gap-2 text-[13px]">
            <Switch checked={errorsOnly} onCheckedChange={(v) => url.set({ errors: v ? "1" : null })} aria-label="Errors only" /> Errors only
          </label>
          {activeFilters.length ? (
            <Button size="sm" variant="ghost" onClick={() => url.set({ status: null, method: null, key: null, operation: null, errors: null, from: null, to: null })}>
              <X /> Clear
            </Button>
          ) : null}
        </Toolbar>
        {logs.isLoading ? (
          <TableSkeleton cols={6} />
        ) : logs.error ? (
          <ErrorState error={logs.error} onRetry={() => logs.refetch()} />
        ) : (
          <DataTable
            caption="Request log"
            columns={columns}
            rows={rows}
            rowKey={(r) => r.requestId}
            selectedKey={selected}
            sort={url.get("sort")}
            onSortChange={(s) => url.set({ sort: s })}
            onRowClick={(r) => url.set({ id: r.requestId })}
            empty={
              <EmptyState icon={ScrollText} title={activeFilters.length ? "No requests match these filters" : "No requests yet"} action={activeFilters.length ? undefined : <Button size="sm" asChild><Link href="/docs">Make your first call</Link></Button>}>
                {activeFilters.length ? "Widen the time range or clear filters." : "Requests made with this environment's API keys appear here within seconds."}
              </EmptyState>
            }
          />
        )}
        {logs.hasNextPage ? (
          <div className="border-t border-border p-2 text-center">
            <Button size="sm" variant="ghost" onClick={() => logs.fetchNextPage()} loading={logs.isFetchingNextPage}>
              Load older requests
            </Button>
          </div>
        ) : null}
      </Card>
      <LogDrawer environment={environment} requestId={selected} onClose={() => url.set({ id: null })} />
    </Page>
  );
}

function LogDrawer({ environment, requestId, onClose }: { environment: Environment; requestId: string | null; onClose: () => void }) {
  const q = useApi<RequestLogDetail>(requestId ? { operation: "getRequestLog", path: { environmentId: environment.id, requestId } } : null);
  const e = q.data?.entry;
  return (
    <Drawer open={Boolean(requestId)} onOpenChange={(o) => !o && onClose()} title="Request" description={requestId ? <Mono>{requestId}</Mono> : undefined}>
      {q.isLoading ? (
        <TableSkeleton rows={4} cols={2} />
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} compact />
      ) : e ? (
        <div className="grid gap-6">
          <DefinitionList
            items={[
              ["Request ID", <span key="r" className="inline-flex items-center gap-1"><Mono>{e.requestId}</Mono><CopyButton value={e.requestId} small label="Copy request ID" /></span>],
              ["Time", formatTimestamp(e.occurredAt)],
              ["Status", <Badge key="s" tone={httpTone(e.status)}>{e.status}</Badge>],
              ["Request", <Mono key="m">{`${e.method} ${e.path}`}</Mono>],
              ["Operation", <Mono key="o">{e.operation}</Mono>],
              ["Latency", formatMs(e.latencyMs)],
              ["Error code", e.errorCode ? <Mono key="e" className="text-destructive">{e.errorCode}</Mono> : "—"],
              ["API key", e.credentialId ? <Link key="k" className="text-primary hover:underline" href={`/keys?key=${e.credentialId}`}><Mono>{e.credentialId}</Mono></Link> : "—"],
              ["SDK", e.sdk ? <Mono key="sdk">{e.sdk}</Mono> : "—"],
            ]}
          />
          <div>
            <h3 className="mb-2 text-[13px] font-semibold">Related webhook deliveries</h3>
            {q.data!.webhookDeliveries.length === 0 ? (
              <p className="text-[13px] text-muted-foreground">No webhook deliveries were caused by this request.</p>
            ) : (
              <ul className="divide-y divide-border rounded-md border border-border">
                {q.data!.webhookDeliveries.map((d) => (
                  <li key={d.deliveryId} className="flex items-center gap-3 px-3 py-2 text-[13px]">
                    <Badge tone={statusTone(d.status)}>{d.status}</Badge>
                    <Mono className="flex-1 truncate">{d.eventType}</Mono>
                    <Link className="text-xs text-primary hover:underline" href={`/webhooks?id=${d.webhookId}&delivery=${d.deliveryId}`}>
                      Open
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="flex gap-2">
            <Button size="sm" asChild>
              <Link href={`/support?create=1&requestId=${encodeURIComponent(e.requestId)}`}>Ask support about this request</Link>
            </Button>
          </div>
        </div>
      ) : null}
    </Drawer>
  );
}
