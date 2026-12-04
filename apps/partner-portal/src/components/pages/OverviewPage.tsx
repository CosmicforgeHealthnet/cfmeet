"use client";

import { ArrowRight, CheckCircle2, Circle, ExternalLink, MailOpen, Radio, Rocket } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import * as React from "react";

import { CreateWorkspaceDialog } from "@/components/shell/AppShell";
import { RequestsChart } from "@/components/ui/chart";
import { EmptyState, ErrorState, useToast } from "@/components/ui/feedback";
import { EnvBadge, Page, PageHeader, StatTile } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Mono, Skeleton } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf } from "@/lib/partner/client";
import { formatDuration, formatMs, formatNumber, formatPercent, formatRelative, hoursAgo, humanize, safeLink, statusTone } from "@/lib/partner/presentation";
import type { DataPage, ErrorGroup, Onboarding, OnboardingStepKey, Overview, PendingInvitation, ProductionAccessStatus, UsageSeries } from "@/lib/partner/types";
import { useSession } from "@/lib/session";

const STEPS: Record<OnboardingStepKey, { label: string; href: string; help: string }> = {
  API_KEY_CREATED: { label: "Create an API key", href: "/keys?create=1", help: "Server-side key for the Sandbox." },
  FIRST_API_CALL: { label: "Make your first API call", href: "/docs", help: "Copy a quickstart and run it." },
  WEBHOOK_ADDED: { label: "Add a webhook endpoint", href: "/webhooks?create=1", help: "Receive events on your server." },
  USER_TOKEN_ISSUED: { label: "Issue a user token", href: "/users", help: "Let an end user join from your app." },
  GO_LIVE_REQUESTED: { label: "Request go-live", href: "/go-live", help: "CF Meet reviews and unlocks Production." },
};

export function OverviewPage() {
  const c = useConsole();
  const { account } = useSession();
  const url = useUrlState();
  const [creating, setCreating] = React.useState(false);
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (url.get("createWorkspace") === "1") setCreating(true);
  }, [url]);

  const first = account?.displayName?.split(" ")[0];
  return (
    <Page>
      <PageHeader
        title={first ? `Welcome back, ${first}` : "Overview"}
        description={c.workspace ? `${c.workspace.displayName}${c.project ? ` · ${c.project.displayName}` : ""}` : "Your partner workspaces"}
        meta={<EnvBadge env={c.environment} />}
      />
      <PendingInvitations />
      {!c.workspace && !c.workspacesLoading ? (
        <Card>
          <EmptyState icon={Rocket} title="Create your first workspace" action={<Button variant="primary" onClick={() => setCreating(true)}>Create workspace</Button>}>
            A workspace holds your projects, API keys, webhooks and team.
          </EmptyState>
        </Card>
      ) : c.workspace ? (
        <Dashboard />
      ) : (
        <Skeleton className="h-64" />
      )}
      <CreateWorkspaceDialog
        open={creating}
        onOpenChange={(o) => {
          setCreating(o);
          if (!o) url.set({ createWorkspace: null });
        }}
      />
    </Page>
  );
}

function Dashboard() {
  const c = useConsole();
  const router = useRouter();
  const org = c.workspace!.id;
  const env = c.environment;
  // Window anchored to page load: polling refreshes data, the 24 h range moves with it.
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 60_000);
    return () => clearInterval(t);
  }, []);
  const from = hoursAgo(now, 24);
  const to = new Date(now).toISOString();

  const overview = useApi<Overview>({ operation: "getPartnerOverview", path: { organizationId: org }, query: { environmentId: env?.id } }, { poll: 10_000 });
  const series = useApi<UsageSeries>({ operation: "getUsageSeries", path: { organizationId: org }, query: { from, to, granularity: "hour", environmentId: env?.id } }, { poll: 10_000, keepPrevious: true });
  const onboarding = useApi<Onboarding>({ operation: "getOnboarding", path: { organizationId: org } }, { poll: 10_000 });
  const errors = useApi<DataPage<ErrorGroup>>(env ? { operation: "listErrorGroups", path: { environmentId: env.id }, query: { from, to } } : null, { poll: 10_000, keepPrevious: true });
  const access = useApi<ProductionAccessStatus>(c.project ? { operation: "getProductionAccess", path: { projectId: c.project.id } } : null);

  const o = overview.data;
  const errorRateTone = o?.errorRate != null ? (o.errorRate >= 0.05 ? "bad" : o.errorRate >= 0.01 ? "warn" : undefined) : undefined;
  const logsHref = (extra = "") => `/logs?from=${encodeURIComponent(from)}${extra}`;

  return (
    <div className="grid gap-4">
      <div className="flex items-center justify-between">
        <h2 className="text-[13px] font-medium text-muted-foreground">Last 24 hours</h2>
        <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground" aria-live="polite">
          <Radio className="size-3.5 text-success" /> Live · updated {formatRelative(o?.asOf ?? null)}
        </span>
      </div>
      {overview.error ? <ErrorState error={overview.error} onRetry={() => overview.refetch()} compact /> : null}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {overview.isLoading ? (
          Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-[92px]" />)
        ) : (
          <>
            <StatTile label="API calls" value={formatNumber(o?.calls)} href={logsHref()} sub="View request log" />
            <StatTile label="Error rate" value={formatPercent(o?.errorRate)} tone={errorRateTone} href={logsHref("&errors=1")} sub="4xx and 5xx" />
            <StatTile label="p95 latency" value={formatMs(o?.p95LatencyMs)} href="/usage?range=24h" sub="Across all endpoints" />
            <StatTile label="Webhook success" value={formatPercent(o?.webhookSuccessRate)} tone={o?.webhookSuccessRate != null && o.webhookSuccessRate < 0.95 ? "warn" : undefined} href="/webhooks" sub="Deliveries answered 2xx" />
          </>
        )}
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Requests and errors"
            description="Per hour. Click a point to open its logs."
            actions={
              <Button size="sm" variant="ghost" asChild>
                <Link href="/usage?range=24h">
                  Usage <ArrowRight />
                </Link>
              </Button>
            }
          />
          <div className="p-4">
            {series.isLoading ? (
              <Skeleton className="h-[200px]" />
            ) : series.error ? (
              <ErrorState error={series.error} onRetry={() => series.refetch()} compact />
            ) : (series.data?.series.length ?? 0) === 0 || series.data!.series.every((p) => p.requests === 0) ? (
              <EmptyState icon={Radio} title="No traffic yet" action={<Button size="sm" asChild><Link href="/docs">Make your first call</Link></Button>}>
                Calls made with this environment&apos;s keys show up here within a minute.
              </EmptyState>
            ) : (
              <RequestsChart
                points={series.data!.series}
                labelFor={(b) => new Date(b).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                onSelect={(p) => {
                  const start = Date.parse(p.bucket);
                  router.push(`/logs?from=${encodeURIComponent(new Date(start).toISOString())}&to=${encodeURIComponent(new Date(start + 3_600_000).toISOString())}`);
                }}
              />
            )}
          </div>
        </Card>
        <Checklist query={onboarding} />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Recent errors"
            description="Grouped by error code, with how to fix them"
            actions={
              <Button size="sm" variant="ghost" asChild>
                <Link href={logsHref("&errors=1")}>
                  Logs <ArrowRight />
                </Link>
              </Button>
            }
          />
          {errors.isLoading ? (
            <div className="p-4">
              <Skeleton className="h-24" />
            </div>
          ) : errors.error ? (
            <ErrorState error={errors.error} onRetry={() => errors.refetch()} />
          ) : listOf(errors.data).length === 0 ? (
            <EmptyState icon={CheckCircle2} title="No errors in the last 24 hours">Nice. Errors your integration hits will be grouped here with a fix.</EmptyState>
          ) : (
            <ul className="divide-y divide-border">
              {listOf(errors.data)
                .slice(0, 6)
                .map((g) => {
                  const docs = safeLink(g.docsUrl);
                  return (
                    <li key={`${g.errorCode}-${g.operation}-${g.status}`} className="flex items-start gap-3 px-4 py-3">
                      <Badge tone={g.status >= 500 ? "bad" : "warn"}>{g.status}</Badge>
                      <div className="min-w-0 flex-1">
                        <p className="text-[13px]">
                          <Mono>{g.errorCode}</Mono> <span className="text-muted-foreground">on</span> <Mono className="text-muted-foreground">{g.operation}</Mono>
                        </p>
                        {g.hint ? <p className="mt-0.5 text-xs text-muted-foreground">{g.hint}</p> : null}
                        <div className="mt-1 flex gap-3 text-xs">
                          <Link className="text-primary hover:underline" href={`/logs?operation=${encodeURIComponent(g.operation)}&status=${g.status}`}>
                            See requests
                          </Link>
                          {docs ? (
                            <a className="inline-flex items-center gap-1 text-primary hover:underline" href={docs} target="_blank" rel="noopener noreferrer">
                              Docs <ExternalLink className="size-3" />
                            </a>
                          ) : null}
                        </div>
                      </div>
                      <div className="text-right">
                        <p className="text-[13px] font-medium tabular">{formatNumber(g.count)}</p>
                        <p className="text-[11px] text-muted-foreground">{formatRelative(g.lastSeenAt)}</p>
                      </div>
                    </li>
                  );
                })}
            </ul>
          )}
        </Card>
        <Card>
          <CardHeader title="Go-live" description={c.project?.displayName} />
          <div className="p-4 text-[13px]">
            {access.isLoading ? (
              <Skeleton className="h-16" />
            ) : access.data ? (
              <div className="grid gap-3">
                <div className="flex items-center gap-2">
                  <Badge tone={statusTone(access.data.currentRequest?.state ?? access.data.state)} dot>
                    {humanize(access.data.currentRequest?.state ?? access.data.state)}
                  </Badge>
                </div>
                <p className="text-muted-foreground">
                  {c.productionUnlocked
                    ? "Production is unlocked. Switch to Production in the top bar."
                    : access.data.currentRequest?.state === "NEEDS_INFO"
                      ? "CF Meet asked for more information. Reply to continue the review."
                      : access.data.currentRequest
                        ? "Your request is with CF Meet for review."
                        : "When your Sandbox integration works, request Production access."}
                </p>
                <Button size="sm" variant={access.data.currentRequest?.state === "NEEDS_INFO" ? "primary" : "secondary"} asChild>
                  <Link href="/go-live">{access.data.currentRequest ? "View status" : "Start go-live"}</Link>
                </Button>
              </div>
            ) : (
              <p className="text-muted-foreground">Select a project to see its go-live status.</p>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

function Checklist({ query }: { query: ReturnType<typeof useApi<Onboarding>> }) {
  const data = query.data;
  const steps = data?.steps ?? [];
  const done = steps.filter((s) => s.done).length;
  return (
    <Card>
      <CardHeader title="Getting started" description={steps.length ? `${done} of ${steps.length} done` : undefined} />
      {query.isLoading ? (
        <div className="p-4">
          <Skeleton className="h-40" />
        </div>
      ) : query.error ? (
        <ErrorState error={query.error} onRetry={() => query.refetch()} />
      ) : (
        <>
          <div className="mx-4 mt-3 h-1 overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuemin={0} aria-valuemax={steps.length} aria-valuenow={done} aria-label="Getting started progress">
            <div className="h-full rounded-full bg-primary transition-all" style={{ width: `${steps.length ? (done / steps.length) * 100 : 0}%` }} />
          </div>
          <ol className="p-2">
            {steps.map((s) => {
              const meta = STEPS[s.key] ?? { label: humanize(s.key), href: "/", help: "" };
              return (
                <li key={s.key}>
                  <Link href={meta.href} className="flex items-start gap-2.5 rounded-md px-2 py-2 hover:bg-hover">
                    {s.done ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" aria-label="Done" /> : <Circle className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-label="Not done" />}
                    <span className="min-w-0">
                      <span className={s.done ? "block text-[13px] text-muted-foreground line-through" : "block text-[13px] font-medium"}>{meta.label}</span>
                      <span className="block text-xs text-muted-foreground">{s.done && s.doneAt ? `Done ${formatRelative(s.doneAt)}` : meta.help}</span>
                    </span>
                  </Link>
                </li>
              );
            })}
          </ol>
          {data?.timeToFirstCallSeconds != null ? (
            <p className="border-t border-border px-4 py-2.5 text-xs text-muted-foreground">
              Time to first call: <span className="font-medium text-foreground">{formatDuration(data.timeToFirstCallSeconds)}</span>
            </p>
          ) : null}
        </>
      )}
    </Card>
  );
}

function PendingInvitations() {
  const c = useConsole();
  const toast = useToast();
  const q = useApi<DataPage<PendingInvitation>>({ operation: "listPartnerInvitations" });
  const accept = useApiMutation<string>((id) => ({ operation: "acceptPartnerInvitation", path: { invitationId: id } }), {
    invalidate: ["listPartnerInvitations", "listOrganizations"],
  });
  const decline = useApiMutation<string>((id) => ({ operation: "declinePartnerInvitation", path: { invitationId: id } }), { invalidate: ["listPartnerInvitations"] });
  const items = listOf(q.data);
  if (!items.length) return null;
  return (
    <Card className="mb-4 border-primary/30">
      <CardHeader title="Pending invitations" description="Workspaces that invited your email" />
      <ul className="divide-y divide-border">
        {items.map((inv) => (
          <li key={inv.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
            <MailOpen className="size-4 text-primary" />
            <div className="min-w-0 flex-1">
              <p className="text-[13px] font-medium">{inv.organizationName}</p>
              <p className="text-xs text-muted-foreground">
                As {inv.role.toLowerCase()} · expires {formatRelative(inv.expiresAt)}
              </p>
            </div>
            <Button size="sm" onClick={() => decline.mutate(inv.id, { onError: toast.error, onSuccess: () => toast.info("Invitation declined") })} loading={decline.isPending && decline.variables === inv.id}>
              Decline
            </Button>
            <Button
              size="sm"
              variant="primary"
              loading={accept.isPending && accept.variables === inv.id}
              onClick={() =>
                accept.mutate(inv.id, {
                  onError: toast.error,
                  onSuccess: () => {
                    c.setWorkspace(inv.organizationId);
                    toast.ok("Joined workspace", inv.organizationName);
                  },
                })
              }
            >
              Accept
            </Button>
          </li>
        ))}
      </ul>
    </Card>
  );
}
