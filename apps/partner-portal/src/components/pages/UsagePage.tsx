"use client";

import { AlertTriangle, ChartColumn, Download } from "lucide-react";
import { useRouter } from "next/navigation";
import * as React from "react";

import { LimitsTable } from "@/components/pages/ProjectsPage";
import { RequestsChart } from "@/components/ui/chart";
import { EmptyState, ErrorState, TableSkeleton, useToast } from "@/components/ui/feedback";
import { EnvBadge, Page, PageHeader, RequireEnvironment, StatTile } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Mono, Select, Skeleton } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { saveBlob, useApi, useUrlState } from "@/lib/hooks";
import { listOf } from "@/lib/partner/client";
import { formatMs, formatNumber, formatPercent, humanize } from "@/lib/partner/presentation";
import type { DataPage, EndpointUsage, Environment, UsageSeries, UsageSummary, UsageWarnings, Workspace } from "@/lib/partner/types";
import { partnerClient } from "@/lib/session";

const RANGES = { "24h": { hours: 24, granularity: "hour" }, "7d": { hours: 168, granularity: "day" }, "30d": { hours: 720, granularity: "day" } } as const;
type Range = keyof typeof RANGES;

export function UsagePage() {
  return <RequireEnvironment>{({ workspace, environment }) => <Usage workspace={workspace} environment={environment} />}</RequireEnvironment>;
}

function Usage({ workspace, environment }: { workspace: Workspace; environment: Environment }) {
  const url = useUrlState();
  const router = useRouter();
  const toast = useToast();
  const range = ((url.get("range") as Range) in RANGES ? url.get("range") : "7d") as Range;
  const granularity = url.get("granularity") === "hour" || url.get("granularity") === "day" ? (url.get("granularity") as "hour" | "day") : RANGES[range].granularity;
  const [anchor] = React.useState(() => Date.now());
  const fromMs = anchor - RANGES[range].hours * 3_600_000;
  const from = new Date(fromMs).toISOString();
  const to = new Date(anchor).toISOString();
  const [exporting, setExporting] = React.useState(false);

  const series = useApi<UsageSeries>({ operation: "getUsageSeries", path: { organizationId: workspace.id }, query: { from, to, granularity, environmentId: environment.id } }, { poll: 60_000, keepPrevious: true });
  const endpoints = useApi<DataPage<EndpointUsage>>({ operation: "getEndpointUsage", path: { organizationId: workspace.id }, query: { from, to, environmentId: environment.id } }, { keepPrevious: true });
  const summary = useApi<UsageSummary>({ operation: "getEnvironmentUsage", path: { environmentId: environment.id }, query: { from: from.slice(0, 10), to: to.slice(0, 10) } });
  const warnings = useApi<UsageWarnings>({ operation: "listEnvironmentUsageWarnings", path: { environmentId: environment.id } }, { poll: 60_000 });

  const points = series.data?.series ?? [];
  const totalRequests = points.reduce((s, p) => s + p.requests, 0);
  const totalErrors = points.reduce((s, p) => s + p.errors, 0);
  const p95 = points.reduce<number | null>((m, p) => (p.p95Ms != null && (m == null || p.p95Ms > m) ? p.p95Ms : m), null);

  async function exportCsv() {
    setExporting(true);
    try {
      const { blob } = await partnerClient.download({
        operation: "exportEnvironmentUsage",
        path: { environmentId: environment.id },
        query: { from: from.slice(0, 10), to: to.slice(0, 10), format: "csv", granularity: "daily" },
        accept: "text/csv",
      });
      saveBlob(blob, `cfmeet-usage-${environment.kind.toLowerCase()}-${from.slice(0, 10)}-${to.slice(0, 10)}.csv`);
    } catch (err) {
      toast.error(err);
    } finally {
      setExporting(false);
    }
  }

  const columns: Column<EndpointUsage>[] = [
    { key: "op", header: "Endpoint", cell: (e) => <span className="block max-w-[420px] truncate"><Mono>{e.method}</Mono> <Mono className="text-muted-foreground">{e.path}</Mono></span>, sort: (e) => e.path },
    { key: "operation", header: "Operation", cell: (e) => <Mono className="text-muted-foreground">{e.operation}</Mono>, sort: (e) => e.operation, hideOnMobile: true },
    { key: "requests", header: "Requests", cell: (e) => formatNumber(e.requests), sort: (e) => e.requests, align: "right" },
    { key: "errors", header: "Errors", cell: (e) => <span className={e.errors ? "text-destructive" : undefined}>{formatNumber(e.errors)}</span>, sort: (e) => e.errors, align: "right" },
    { key: "rate", header: "Error rate", cell: (e) => formatPercent(e.requests ? e.errors / e.requests : null), sort: (e) => (e.requests ? e.errors / e.requests : 0), align: "right", hideOnMobile: true },
    { key: "p50", header: "p50", cell: (e) => formatMs(e.p50Ms), sort: (e) => e.p50Ms ?? -1, align: "right", hideOnMobile: true },
    { key: "p95", header: "p95", cell: (e) => formatMs(e.p95Ms), sort: (e) => e.p95Ms ?? -1, align: "right" },
  ];

  const warn = warnings.data?.items ?? [];
  return (
    <Page wide>
      <PageHeader
        title="Usage"
        meta={<EnvBadge env={environment} />}
        description="Requests, errors and latency, by time and by endpoint. Metering for limits and reporting."
        actions={
          <>
            <Select aria-label="Range" className="w-32" value={range} onChange={(e) => url.set({ range: e.target.value, granularity: null })}>
              <option value="24h">Last 24 h</option>
              <option value="7d">Last 7 days</option>
              <option value="30d">Last 30 days</option>
            </Select>
            <Select aria-label="Granularity" className="w-28" value={granularity} onChange={(e) => url.set({ granularity: e.target.value })}>
              <option value="hour">By hour</option>
              <option value="day">By day</option>
            </Select>
            <Button onClick={exportCsv} loading={exporting}>
              <Download /> Export CSV
            </Button>
          </>
        }
      />
      {warn.length ? (
        <div className="mb-4 grid gap-2">
          {warn.map((w) => (
            <div key={w.limit} role="status" className={`flex items-center gap-2 rounded-md border px-3 py-2 text-[13px] ${w.level === "EXHAUSTED" ? "border-destructive/30 bg-destructive/5" : "border-warning/30 bg-warning/10"}`}>
              <AlertTriangle className={`size-4 ${w.level === "EXHAUSTED" ? "text-destructive" : "text-warning"}`} />
              <span className="font-medium">{humanize(w.limit)}</span>
              <span className="text-muted-foreground">
                {formatNumber(w.current)} of {formatNumber(w.ceiling)} ({formatPercent(w.ratio, 0)}) {w.level === "EXHAUSTED" ? "— limit reached, requests are refused" : "— approaching the limit"}
              </span>
            </div>
          ))}
        </div>
      ) : null}
      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {series.isLoading ? (
          Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-[92px]" />)
        ) : (
          <>
            <StatTile label="Requests" value={formatNumber(totalRequests)} href={`/logs?from=${encodeURIComponent(from)}`} />
            <StatTile label="Errors" value={formatNumber(totalErrors)} tone={totalErrors ? "warn" : undefined} href={`/logs?from=${encodeURIComponent(from)}&errors=1`} />
            <StatTile label="Error rate" value={formatPercent(totalRequests ? totalErrors / totalRequests : null)} />
            <StatTile label={`Worst p95 (per ${granularity})`} value={formatMs(p95)} />
          </>
        )}
      </div>
      <Card className="mb-4">
        <CardHeader title="Requests and errors" description={`Per ${granularity}. Click a point to see its requests.`} />
        <div className="p-4">
          {series.isLoading ? (
            <Skeleton className="h-[220px]" />
          ) : series.error ? (
            <ErrorState error={series.error} onRetry={() => series.refetch()} compact />
          ) : totalRequests === 0 ? (
            <EmptyState icon={ChartColumn} title="No requests in this range">Requests made with this environment&apos;s keys are counted here.</EmptyState>
          ) : (
            <RequestsChart
              points={points}
              height={220}
              labelFor={(b) => (granularity === "hour" ? new Date(b).toLocaleString([], { day: "2-digit", hour: "2-digit", minute: "2-digit" }) : new Date(b).toLocaleDateString([], { month: "short", day: "numeric" }))}
              onSelect={(p) => {
                const start = Date.parse(p.bucket);
                const len = granularity === "hour" ? 3_600_000 : 86_400_000;
                router.push(`/logs?from=${encodeURIComponent(new Date(start).toISOString())}&to=${encodeURIComponent(new Date(start + len).toISOString())}`);
              }}
            />
          )}
        </div>
      </Card>
      <Card className="mb-4">
        <CardHeader title="By endpoint" />
        {endpoints.isLoading ? (
          <TableSkeleton cols={6} />
        ) : endpoints.error ? (
          <ErrorState error={endpoints.error} onRetry={() => endpoints.refetch()} />
        ) : (
          <DataTable
            caption="Usage by endpoint"
            columns={columns}
            rows={listOf(endpoints.data)}
            rowKey={(e) => `${e.method} ${e.path}`}
            sort={url.get("sort") ?? "-requests"}
            onSortChange={(s) => url.set({ sort: s })}
            onRowClick={(e) => router.push(`/logs?operation=${encodeURIComponent(e.operation)}&from=${encodeURIComponent(from)}`)}
            empty={<EmptyState title="No endpoint usage in this range" />}
          />
        )}
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Metered usage" description="Totals by usage type for the range (days, UTC)" />
          {summary.isLoading ? (
            <TableSkeleton rows={3} cols={2} />
          ) : summary.error ? (
            <ErrorState error={summary.error} onRetry={() => summary.refetch()} />
          ) : (summary.data?.totals ?? []).length === 0 ? (
            <EmptyState title="Nothing metered yet" />
          ) : (
            <ul className="divide-y divide-border">
              {summary.data!.totals.map((t) => (
                <li key={t.usageType} className="flex items-center justify-between px-4 py-2.5 text-[13px]">
                  <span>{humanize(t.usageType)}</span>
                  <span className="tabular">
                    {formatNumber(t.quantity)} <span className="text-muted-foreground">{t.unit.toLowerCase().replace(/_/g, " ")}</span>
                  </span>
                </li>
              ))}
              {summary.data?.sandbox ? (
                <li className="px-4 py-2 text-xs text-muted-foreground">
                  <Badge tone="warn">Sandbox</Badge> Sandbox usage is never billed.
                </li>
              ) : null}
            </ul>
          )}
        </Card>
        <Card>
          <CardHeader title="Limits" description="Effective limits of this environment" />
          <LimitsTable environment={environment} />
        </Card>
      </div>
    </Page>
  );
}
