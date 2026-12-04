"use client";

import { AlertTriangle, CheckCircle2, Circle, MessageSquareReply, Rocket, XCircle } from "lucide-react";
import * as React from "react";

import { COUNTRIES } from "@/components/auth/countries";
import { EmptyState, ErrorState, useToast } from "@/components/ui/feedback";
import { ConfirmDialog } from "@/components/ui/overlays";
import { Page, PageHeader, RequireEnvironment } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Checkbox, Field, Input, Select, Skeleton, Textarea, cn } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { formatTimestamp, humanize, statusTone } from "@/lib/partner/presentation";
import { PRODUCTION_CAPABILITIES, type DataPage, type Page as ListPage, type Prechecks, type ProductionAccessRequest, type ProductionAccessStatus, type ProductionCapability, type Project, type TimelineEntry } from "@/lib/partner/types";

const PRECHECK_LABELS: Record<string, string> = {
  WEBHOOK_HTTPS_REACHABLE: "Webhook endpoint is HTTPS and reachable",
  ALLOWED_WEBSITES_SET: "Allowed websites are set",
  SUPPORT_CONTACT_SET: "Support contact is set",
  ERROR_RATE_OK: "Error rate under 5% over 7 days",
  SANDBOX_TRAFFIC_SEEN: "Sandbox traffic seen",
};

const OPEN_STATES = new Set(["PRODUCTION_REQUESTED", "UNDER_REVIEW", "NEEDS_INFO", "APPROVED"]);

export function GoLivePage() {
  return <RequireEnvironment needs="project">{({ project }) => <GoLive project={project} />}</RequireEnvironment>;
}

function GoLive({ project }: { project: Project }) {
  const c = useConsole();
  const status = useApi<ProductionAccessStatus>({ operation: "getProductionAccess", path: { projectId: project.id } }, { poll: 30_000 });
  const requests = useApi<ListPage<ProductionAccessRequest>>({ operation: "listProductionAccessRequests", path: { projectId: project.id }, query: { limit: 20 } });
  const prechecks = useApi<Prechecks>({ operation: "getProductionPrechecks", path: { projectId: project.id } });
  const current = status.data?.currentRequest ?? listOf(requests.data).find((r) => OPEN_STATES.has(r.state)) ?? null;
  const history = listOf(requests.data).filter((r) => r.id !== current?.id);

  return (
    <Page>
      <PageHeader
        title="Go live"
        description={<>Request Production access for <strong>{project.displayName}</strong>. CF Meet verifies every request; decisions are made by CF Meet staff, never automatically.</>}
        meta={status.data ? <Badge tone={statusTone(current?.state ?? status.data.state)} dot>{humanize(current?.state ?? status.data.state)}</Badge> : null}
      />
      {status.error ? <ErrorState error={status.error} onRetry={() => status.refetch()} compact className="mb-4" /> : null}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="grid gap-4 lg:col-span-2">
          {status.isLoading ? (
            <Skeleton className="h-64" />
          ) : current ? (
            <CurrentRequest request={current} />
          ) : c.productionUnlocked ? (
            <Card>
              <EmptyState icon={Rocket} title="Production is live">Switch to Production in the top bar to create Production keys and webhooks.</EmptyState>
            </Card>
          ) : c.can("ProductionAccessRequest") ? (
            <Application project={project} catalogue={status.data?.capabilityCatalogue ?? []} prechecks={prechecks.data} />
          ) : (
            <Card>
              <EmptyState icon={Rocket} title="Only workspace owners request go-live">Ask an owner of this workspace to submit the application.</EmptyState>
            </Card>
          )}
          {history.length ? (
            <Card>
              <CardHeader title="Earlier requests" />
              <ul className="divide-y divide-border">
                {history.map((r) => (
                  <li key={r.id} className="flex items-center gap-3 px-4 py-2.5 text-[13px]">
                    <Badge tone={statusTone(r.state)}>{humanize(r.state)}</Badge>
                    <span className="flex-1 truncate text-muted-foreground">{r.requestedCapabilities.map(humanize).join(", ")}</span>
                    <span className="text-xs text-muted-foreground">{formatTimestamp(r.createdAt)}</span>
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}
        </div>
        <PrecheckList query={prechecks} />
      </div>
    </Page>
  );
}

function PrecheckList({ query }: { query: ReturnType<typeof useApi<Prechecks>> }) {
  const checks = query.data?.checks ?? [];
  return (
    <Card className="h-fit">
      <CardHeader title="Readiness checks" description="A recommendation only. Results are attached to your request as evidence." />
      {query.isLoading ? (
        <div className="p-4">
          <Skeleton className="h-40" />
        </div>
      ) : query.error ? (
        <ErrorState error={query.error} onRetry={() => query.refetch()} />
      ) : (
        <ul className="divide-y divide-border">
          {checks.map((ch) => (
            <li key={ch.key} className="flex items-start gap-2.5 px-4 py-2.5">
              {ch.status === "PASS" ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" aria-label="Pass" /> : ch.status === "WARN" ? <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" aria-label="Warning" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-destructive" aria-label="Fail" />}
              <span className="min-w-0">
                <span className="block text-[13px]">{PRECHECK_LABELS[ch.key] ?? humanize(ch.key)}</span>
                {ch.detail ? <span className="block text-xs text-muted-foreground">{ch.detail}</span> : null}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function Application({ project, catalogue, prechecks }: { project: Project; catalogue: ProductionAccessStatus["capabilityCatalogue"]; prechecks?: Prechecks }) {
  const toast = useToast();
  const options = catalogue.length ? catalogue.map((c) => c.name) : PRODUCTION_CAPABILITIES;
  const regulated = new Set(catalogue.filter((c) => c.regulated).map((c) => c.name));
  const [caps, setCaps] = React.useState<ProductionCapability[]>(["PLATFORM_CONTROL"]);
  const [form, setForm] = React.useState({ legalEntityName: "", registeredAddress: "", country: "", website: "", useCase: "", expectedMonthlyActiveUsers: "", dpa: false });
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const websiteBad = form.website !== "" && !/^https:\/\/\S+$/.test(form.website);
  const mau = form.expectedMonthlyActiveUsers === "" ? null : Number(form.expectedMonthlyActiveUsers);
  const mauBad = mau != null && (!Number.isInteger(mau) || mau < 0);
  const valid = caps.length > 0 && form.legalEntityName.trim() && form.registeredAddress.trim() && form.country && !websiteBad && form.useCase.trim() && !mauBad && form.dpa;
  const failing = (prechecks?.checks ?? []).filter((c) => c.status === "FAIL").length;
  const submit = useApiMutation<void, ProductionAccessRequest>(
    () => ({
      operation: "submitProductionAccessRequest",
      path: { projectId: project.id },
      body: {
        capabilities: caps,
        useCaseSummary: form.useCase.trim().slice(0, 1000),
        legalEntityName: form.legalEntityName.trim(),
        registeredAddress: form.registeredAddress.trim(),
        country: form.country,
        ...(form.website.trim() ? { website: form.website.trim() } : {}),
        useCase: form.useCase.trim(),
        ...(mau != null ? { expectedMonthlyActiveUsers: mau } : {}),
        dataProcessingAgreementAccepted: true,
      },
      idempotencyKey: key,
    }),
    { invalidate: ["getProductionAccess", "listProductionAccessRequests", "getOnboarding"], onSuccess: () => (toast.ok("Request submitted", "CF Meet will review it and notify you."), setKey(newIdempotencyKey())) },
  );
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));
  return (
    <Card>
      <CardHeader title="Production application" description="Tell CF Meet who you are and what you're launching." />
      <form
        className="grid gap-4 p-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid) submit.mutate(undefined, { onError: toast.error });
        }}
      >
        <fieldset>
          <legend className="mb-2 text-xs font-medium">Capabilities</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {options.map((cap) => (
              <label key={cap} className="flex items-center gap-2 text-[13px]">
                <Checkbox checked={caps.includes(cap)} onCheckedChange={(v) => setCaps((cs) => (v === true ? [...new Set([...cs, cap])] : cs.filter((x) => x !== cap)))} />
                {humanize(cap)}
                {regulated.has(cap) ? <Badge tone="warn">Regulated</Badge> : null}
              </label>
            ))}
          </div>
        </fieldset>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Legal entity name" htmlFor="ga-legal">
            <Input id="ga-legal" value={form.legalEntityName} onChange={set("legalEntityName")} autoComplete="organization" />
          </Field>
          <Field label="Country of registration" htmlFor="ga-country">
            <Select id="ga-country" value={form.country} onChange={set("country")}>
              <option value="">Choose…</option>
              {COUNTRIES.map(([code, name]) => (
                <option key={code} value={code}>
                  {name}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <Field label="Registered address" htmlFor="ga-address">
          <Textarea id="ga-address" value={form.registeredAddress} onChange={set("registeredAddress")} rows={2} autoComplete="street-address" />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Website (optional)" htmlFor="ga-website" error={websiteBad ? "Use a full https:// address." : null}>
            <Input id="ga-website" type="url" value={form.website} onChange={set("website")} placeholder="https://" />
          </Field>
          <Field label="Expected monthly active users (optional)" htmlFor="ga-mau" error={mauBad ? "A whole number, 0 or more." : null}>
            <Input id="ga-mau" type="number" min={0} value={form.expectedMonthlyActiveUsers} onChange={set("expectedMonthlyActiveUsers")} />
          </Field>
        </div>
        <Field label="Use case" htmlFor="ga-use" hint="Who uses it, what they do with CF Meet, and in which countries.">
          <Textarea id="ga-use" value={form.useCase} onChange={set("useCase")} rows={4} maxLength={2000} />
        </Field>
        <label className="flex items-start gap-2 text-[13px]">
          <Checkbox className="mt-0.5" checked={form.dpa} onCheckedChange={(v) => setForm((f) => ({ ...f, dpa: v === true }))} />
          <span>
            I accept the{" "}
            <a className="text-primary underline" href="https://cfmeet.com/legal/dpa" target="_blank" rel="noopener">
              CF Meet Data Processing Agreement
            </a>{" "}
            on behalf of this legal entity.
          </span>
        </label>
        {failing ? (
          <p className="flex items-center gap-2 rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-[13px]">
            <AlertTriangle className="size-4 text-warning" /> {failing} readiness check{failing === 1 ? "" : "s"} failing. You can still submit; fixing them speeds up review.
          </p>
        ) : null}
        <div className="flex justify-end">
          <Button variant="primary" type="submit" disabled={!valid} loading={submit.isPending}>
            <Rocket /> Submit for review
          </Button>
        </div>
      </form>
    </Card>
  );
}

function CurrentRequest({ request }: { request: ProductionAccessRequest }) {
  const c = useConsole();
  const toast = useToast();
  const timeline = useApi<DataPage<TimelineEntry>>({ operation: "getProductionAccessTimeline", path: { requestId: request.id } }, { poll: 30_000 });
  const [reply, setReply] = React.useState("");
  const [confirm, setConfirm] = React.useState<null | "cancel" | "activate">(null);
  const respond = useApiMutation<void>(() => ({ operation: "respondProductionAccessRequest", path: { requestId: request.id }, body: { message: reply.trim() } }), {
    invalidate: ["getProductionAccess", "listProductionAccessRequests", "getProductionAccessTimeline"],
    onSuccess: () => (toast.ok("Reply sent", "Your request is back under review."), setReply("")),
  });
  const cancel = useApiMutation<void>(() => ({ operation: "cancelProductionAccessRequest", path: { requestId: request.id } }), { invalidate: ["getProductionAccess", "listProductionAccessRequests"] });
  const activate = useApiMutation<void>(() => ({ operation: "activateProductionAccess", path: { requestId: request.id } }), { invalidate: ["getProductionAccess", "listProductionAccessRequests", "listEnvironments"] });
  const owner = c.can("ProductionAccessRequest");
  const entries = listOf(timeline.data);

  return (
    <Card>
      <CardHeader
        title="Your request"
        description={`Submitted ${formatTimestamp(request.createdAt)} · ${request.requestedCapabilities.map(humanize).join(", ")}`}
        actions={
          owner ? (
            <>
              {request.state === "APPROVED" ? (
                <Button size="sm" variant="primary" onClick={() => setConfirm("activate")}>
                  <Rocket /> Activate Production
                </Button>
              ) : null}
              {request.state !== "APPROVED" ? (
                <Button size="sm" variant="ghost" onClick={() => setConfirm("cancel")}>
                  Withdraw
                </Button>
              ) : null}
            </>
          ) : null
        }
      />
      {request.state === "NEEDS_INFO" ? (
        <div className="border-b border-border bg-warning/5 p-4">
          <p className="mb-2 flex items-center gap-2 text-[13px] font-medium">
            <MessageSquareReply className="size-4 text-warning" /> CF Meet needs more information
          </p>
          <p className="mb-3 text-[13px] text-muted-foreground">{[...entries].reverse().find((e) => e.state === "NEEDS_INFO" && e.message)?.message ?? "See the timeline below."}</p>
          {owner ? (
            <div className="grid gap-2">
              <Textarea value={reply} onChange={(e) => setReply(e.target.value)} maxLength={2000} rows={4} aria-label="Your reply" placeholder="Your answer…" />
              <div className="flex items-center justify-between">
                <span className="text-xs text-muted-foreground tabular">{reply.length}/2000</span>
                <Button size="sm" variant="primary" disabled={!reply.trim()} loading={respond.isPending} onClick={() => respond.mutate(undefined, { onError: toast.error })}>
                  Send reply
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
      {request.state === "APPROVED" && request.approvalExpiresAt ? <p className="border-b border-border px-4 py-2.5 text-[13px]">Approved. Activate before {formatTimestamp(request.approvalExpiresAt)} or the approval expires.</p> : null}
      <div className="p-4">
        <h3 className="mb-3 text-[13px] font-semibold">Timeline</h3>
        {timeline.isLoading ? (
          <Skeleton className="h-24" />
        ) : timeline.error ? (
          <ErrorState error={timeline.error} onRetry={() => timeline.refetch()} compact />
        ) : (
          <ol className="relative ml-2 border-l border-border">
            {entries.map((e, i) => (
              <li key={`${e.at}-${i}`} className="mb-4 ml-4 last:mb-0">
                <span className={cn("absolute -left-[5px] mt-1 size-2.5 rounded-full ring-4 ring-card", statusTone(e.state) === "ok" ? "bg-success" : statusTone(e.state) === "bad" ? "bg-destructive" : statusTone(e.state) === "warn" ? "bg-warning" : "bg-muted-foreground")} />
                <p className="text-[13px] font-medium">
                  {humanize(e.state)} <span className="font-normal text-muted-foreground">· {e.actorKind === "STAFF" ? "CF Meet" : e.actorKind === "PARTNER" ? "You" : "System"}</span>
                </p>
                <p className="text-xs text-muted-foreground">{formatTimestamp(e.at)}{e.reasonCode ? ` · ${humanize(e.reasonCode)}` : ""}</p>
                {e.message ? <p className="mt-1 whitespace-pre-wrap rounded-md bg-muted/50 px-2.5 py-1.5 text-[13px]">{e.message}</p> : null}
              </li>
            ))}
            {entries.length === 0 ? (
              <li className="ml-4 text-[13px] text-muted-foreground">
                <Circle className="mr-1 inline size-3" /> Waiting for review.
              </li>
            ) : null}
          </ol>
        )}
      </div>
      <ConfirmDialog open={confirm === "cancel"} onOpenChange={(o) => !o && setConfirm(null)} title="Withdraw request?" description="The review stops. You can apply again later." danger confirmLabel="Withdraw" loading={cancel.isPending} onConfirm={() => cancel.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Request withdrawn"), setConfirm(null)) })} />
      <ConfirmDialog
        open={confirm === "activate"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Activate Production?"
        description="Creates the Production environment. Production keys bill real usage and reach real users."
        confirmLabel="Activate"
        loading={activate.isPending}
        onConfirm={() => activate.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Production is live"), setConfirm(null)) })}
      />
    </Card>
  );
}
