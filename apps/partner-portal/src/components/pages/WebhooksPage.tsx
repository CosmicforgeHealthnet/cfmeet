"use client";

import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Plus, RotateCw, Send, Trash2, Webhook } from "lucide-react";
import * as React from "react";

import { EmptyState, ErrorState, SecretOnceDialog, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog, Drawer } from "@/components/ui/overlays";
import { EnvBadge, Page, PageHeader, RequireEnvironment, StatTile } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Checkbox, DefinitionList, Field, Input, Mono, Select, Skeleton, Switch, Tip } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { canReplayDelivery, DELIVERY_STATUS_HELP, formatPercent, formatRelative, formatTimestamp, httpTone, humanize, oneTimeSecret, statusTone, validateWebhookUrl, type OneTimeSecret } from "@/lib/partner/presentation";
import type { ConsoleWebhook, ConsoleWebhookWithSecret, Environment, Page as ListPage, WebhookAttempt, WebhookDelivery, WebhookHealth } from "@/lib/partner/types";
import { DELIVERY_STATUSES } from "@/lib/partner/types";
import { WEBHOOK_EVENT_TYPES } from "@/lib/partner/webhook-events";

export function WebhooksPage() {
  return <RequireEnvironment>{({ environment }) => <Webhooks environment={environment} />}</RequireEnvironment>;
}

function Webhooks({ environment }: { environment: Environment }) {
  const c = useConsole();
  const url = useUrlState();
  const env = environment.id;
  const list = useApi<ListPage<ConsoleWebhook>>({ operation: "listEnvironmentWebhooks", path: { environmentId: env }, query: { limit: 100 } }, { poll: 30_000 });
  const health = useApi<WebhookHealth>({ operation: "getWebhookHealth", path: { environmentId: env } }, { poll: 30_000 });
  const rows = listOf(list.data).filter((w) => w.status !== "DELETED");
  const selected = rows.find((w) => w.webhookId === url.get("id")) ?? null;
  const [secret, setSecret] = React.useState<{ title: string; value: OneTimeSecret } | null>(null);
  const manage = c.can("WebhooksManage");

  const columns: Column<ConsoleWebhook>[] = [
    { key: "url", header: "Endpoint", cell: (w) => <Mono className="block max-w-[420px] truncate">{w.url}</Mono>, sort: (w) => w.url },
    { key: "status", header: "Status", cell: (w) => <Badge tone={statusTone(w.status)} dot>{humanize(w.status)}</Badge>, sort: (w) => w.status },
    { key: "events", header: "Events", cell: (w) => <span className="text-muted-foreground">{w.eventTypes.length === 1 ? w.eventTypes[0] : `${w.eventTypes.length} events`}</span>, hideOnMobile: true },
    {
      key: "health",
      header: "Health",
      cell: (w) =>
        w.health.consecutiveFailures > 0 ? (
          <Badge tone={w.health.disabledReason ? "bad" : "warn"}>{w.health.consecutiveFailures} failing</Badge>
        ) : w.health.lastSuccessAt ? (
          <span className="text-xs text-muted-foreground">OK · {formatRelative(w.health.lastSuccessAt)}</span>
        ) : (
          <span className="text-xs text-muted-foreground">No deliveries yet</span>
        ),
      sort: (w) => w.health.consecutiveFailures,
    },
    { key: "created", header: "Created", cell: (w) => <span className="text-muted-foreground">{formatRelative(w.createdAt)}</span>, sort: (w) => w.createdAt, align: "right", hideOnMobile: true },
  ];

  const h = health.data;
  return (
    <Page wide>
      <PageHeader
        title="Webhooks"
        meta={<EnvBadge env={environment} />}
        description="Endpoints on your server that receive signed events from CF Meet."
        actions={
          manage ? (
            <Button variant="primary" onClick={() => url.set({ create: "1" })}>
              <Plus /> Add endpoint
            </Button>
          ) : null
        }
      />
      <div className="mb-4 grid gap-3 sm:grid-cols-3">
        {health.isLoading ? (
          Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-[92px]" />)
        ) : (
          <>
            <StatTile label="Delivery success (24 h)" value={formatPercent(h?.successRate24h)} tone={h?.successRate24h != null && h.successRate24h < 0.95 ? "warn" : undefined} />
            <StatTile label="Endpoints" value={rows.length} sub={`${rows.filter((w) => w.status === "ACTIVE").length} active`} />
            <StatTile label="Failing endpoints" value={h?.failingEndpoints.length ?? "—"} tone={h?.failingEndpoints.length ? "bad" : undefined} />
          </>
        )}
      </div>
      {h?.failingEndpoints.length ? (
        <Card className="mb-4 border-destructive/30">
          <CardHeader title="Needs attention" description="Endpoints failing consecutive deliveries. CF Meet disables an endpoint after repeated failures." />
          <ul className="divide-y divide-border">
            {h.failingEndpoints.map((f) => (
              <li key={f.webhookId} className="flex flex-wrap items-center gap-3 px-4 py-2.5 text-[13px]">
                <AlertTriangle className="size-4 text-destructive" />
                <Mono className="min-w-0 flex-1 truncate">{f.url}</Mono>
                <span className="text-xs text-muted-foreground">
                  {f.consecutiveFailures} in a row · last status {f.lastStatus ?? "no response"}
                </span>
                {f.disabled ? <Badge tone="bad">Disabled</Badge> : null}
                <Button size="sm" onClick={() => url.set({ id: f.webhookId })}>
                  Inspect
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
      <Card>
        {list.isLoading ? (
          <TableSkeleton cols={5} />
        ) : list.error ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : (
          <DataTable
            caption="Webhook endpoints"
            columns={columns}
            rows={rows}
            rowKey={(w) => w.webhookId}
            selectedKey={selected?.webhookId}
            sort={url.get("sort")}
            onSortChange={(s) => url.set({ sort: s })}
            onRowClick={(w) => url.set({ id: w.webhookId })}
            empty={
              <EmptyState icon={Webhook} title="No webhook endpoints" action={manage ? <Button variant="primary" onClick={() => url.set({ create: "1" })}>Add endpoint</Button> : undefined}>
                Add an HTTPS endpoint to receive call, meeting and messaging events.
              </EmptyState>
            }
          />
        )}
      </Card>
      <CreateWebhookDialog environment={environment} open={url.get("create") === "1"} onOpenChange={(o) => url.set({ create: o ? "1" : null })} onCreated={(r) => setSecret({ title: "Endpoint added", value: oneTimeSecret(r.signingSecret) })} />
      <WebhookDrawer environment={environment} webhook={selected} onClose={() => url.set({ id: null, delivery: null })} onSecret={setSecret} />
      <SecretOnceDialog open={Boolean(secret)} onClose={() => setSecret(null)} title={secret?.title ?? ""} secret={secret?.value ?? null} label="signing secret">
        <p className="text-xs text-muted-foreground">Verify the signature header of every delivery with this secret. See Docs for a verification snippet.</p>
      </SecretOnceDialog>
    </Page>
  );
}

function EventPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const groups = React.useMemo(() => {
    const map = new Map<string, string[]>();
    for (const e of WEBHOOK_EVENT_TYPES) {
      const g = e.split(".")[0];
      map.set(g, [...(map.get(g) ?? []), e]);
    }
    return [...map.entries()];
  }, []);
  const [open, setOpen] = React.useState<string | null>(groups[0]?.[0] ?? null);
  const set = new Set(value);
  const toggle = (e: string, on: boolean) => onChange(on ? [...new Set([...value, e])] : value.filter((x) => x !== e));
  return (
    <div className="max-h-72 overflow-y-auto rounded-md border border-border">
      {groups.map(([g, events]) => {
        const all = events.every((e) => set.has(e));
        const some = events.some((e) => set.has(e));
        return (
          <div key={g} className="border-b border-border last:border-0">
            <div className="flex items-center gap-2 px-3 py-2">
              <Checkbox checked={all ? true : some ? "indeterminate" : false} onCheckedChange={(v) => onChange(v === true ? [...new Set([...value, ...events])] : value.filter((x) => !events.includes(x)))} aria-label={`All ${g} events`} />
              <button type="button" className="flex flex-1 items-center gap-1 text-left text-[13px] font-medium" onClick={() => setOpen(open === g ? null : g)} aria-expanded={open === g}>
                {open === g ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                {g}
                <span className="ml-auto text-xs font-normal text-muted-foreground">
                  {events.filter((e) => set.has(e)).length}/{events.length}
                </span>
              </button>
            </div>
            {open === g ? (
              <div className="grid gap-1 px-3 pb-2 pl-9 sm:grid-cols-2">
                {events.map((e) => (
                  <label key={e} className="flex items-center gap-2 text-[12px]">
                    <Checkbox checked={set.has(e)} onCheckedChange={(v) => toggle(e, v === true)} />
                    <Mono>{e}</Mono>
                  </label>
                ))}
              </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

function CreateWebhookDialog({ environment, open, onOpenChange, onCreated }: { environment: Environment; open: boolean; onOpenChange: (o: boolean) => void; onCreated: (r: ConsoleWebhookWithSecret) => void }) {
  const toast = useToast();
  const [endpoint, setEndpoint] = React.useState("");
  const [events, setEvents] = React.useState<string[]>([]);
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const urlError = endpoint ? validateWebhookUrl(endpoint) : null;
  const create = useApiMutation<void, ConsoleWebhookWithSecret>(
    () => ({ operation: "createEnvironmentWebhook", path: { environmentId: environment.id }, body: { url: endpoint.trim(), eventTypes: events }, idempotencyKey: key }),
    {
      invalidate: ["listEnvironmentWebhooks", "getWebhookHealth"],
      onSuccess: (r) => {
        setEndpoint("");
        setEvents([]);
        setKey(newIdempotencyKey());
        onOpenChange(false);
        onCreated(r);
      },
    },
  );
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Add webhook endpoint"
      size="lg"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" loading={create.isPending} disabled={!endpoint || Boolean(urlError) || events.length === 0} onClick={() => create.mutate(undefined, { onError: toast.error })}>
            Add endpoint
          </Button>
        </>
      }
    >
      <div className="grid gap-4">
        <Field label="Endpoint URL" htmlFor="wh-url" error={urlError} hint="Public HTTPS only. Private networks are refused.">
          <Input id="wh-url" type="url" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="https://api.example.com/cfmeet/webhooks" className="font-mono" autoFocus aria-invalid={Boolean(urlError)} />
        </Field>
        <Field label={`Events (${events.length} selected)`}>
          <EventPicker value={events} onChange={setEvents} />
        </Field>
      </div>
    </Dialog>
  );
}

function WebhookDrawer({ environment, webhook, onClose, onSecret }: { environment: Environment; webhook: ConsoleWebhook | null; onClose: () => void; onSecret: (s: { title: string; value: OneTimeSecret }) => void }) {
  const c = useConsole();
  const toast = useToast();
  const url = useUrlState();
  const manage = c.can("WebhooksManage");
  const [editing, setEditing] = React.useState(false);
  const [events, setEvents] = React.useState<string[]>([]);
  const [confirm, setConfirm] = React.useState<null | "delete" | "rotate">(null);
  const [rotateKey, setRotateKey] = React.useState(() => newIdempotencyKey());
  const statusFilter = url.get("dstatus");
  const path = webhook ? { environmentId: environment.id, webhookId: webhook.webhookId } : null;
  const deliveries = useApi<ListPage<WebhookDelivery>>(path ? { operation: "listEnvironmentWebhookDeliveries", path, query: { limit: 50, status: statusFilter } } : null, { poll: 10_000 });
  const update = useApiMutation<Record<string, unknown>>((body) => ({ operation: "updateEnvironmentWebhook", path: path!, body: { expectedVersion: webhook!.version, ...body } }), { invalidate: ["listEnvironmentWebhooks"] });
  const test = useApiMutation<void>(() => ({ operation: "sendEnvironmentWebhookTest", path: path! }), { invalidate: ["listEnvironmentWebhookDeliveries"] });
  const remove = useApiMutation<void>(() => ({ operation: "deleteEnvironmentWebhook", path: path! }), { invalidate: ["listEnvironmentWebhooks", "getWebhookHealth"] });
  const rotate = useApiMutation<void, ConsoleWebhookWithSecret>(() => ({ operation: "rotateEnvironmentWebhookSecret", path: path!, idempotencyKey: rotateKey }), { invalidate: ["listEnvironmentWebhooks"] });

  const w = webhook;
  return (
    <Drawer open={Boolean(w)} onOpenChange={(o) => !o && onClose()} width="xl" title={w ? <Mono className="text-[14px]">{w.url}</Mono> : "Webhook"} description={w ? `${w.eventTypes.length} events · secret v${w.secretVersion}` : undefined}>
      {w ? (
        <div className="grid gap-6">
          <div className="flex flex-wrap items-center gap-2">
            {manage ? (
              <>
                <label className="mr-2 inline-flex items-center gap-2 text-[13px]">
                  <Switch checked={w.status === "ACTIVE"} onCheckedChange={(v) => update.mutate({ status: v ? "ACTIVE" : "DISABLED" }, { onError: toast.error, onSuccess: () => toast.ok(v ? "Endpoint enabled" : "Endpoint disabled") })} aria-label="Enabled" />
                  {w.status === "ACTIVE" ? "Enabled" : "Disabled"}
                </label>
                <Button size="sm" onClick={() => test.mutate(undefined, { onError: toast.error, onSuccess: () => toast.ok("Test event sent", "It appears under deliveries in a few seconds.") })} loading={test.isPending} disabled={w.status !== "ACTIVE"}>
                  <Send /> Send test event
                </Button>
                <Button size="sm" onClick={() => setConfirm("rotate")}>
                  <RotateCw /> Rotate secret
                </Button>
                <Button
                  size="sm"
                  onClick={() => {
                    setEvents(w.eventTypes);
                    setEditing(true);
                  }}
                >
                  Edit events
                </Button>
                <Button size="sm" variant="danger" onClick={() => setConfirm("delete")}>
                  <Trash2 /> Delete
                </Button>
              </>
            ) : null}
          </div>
          {w.health.disabledReason ? (
            <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-[13px]">
              <AlertTriangle className="mt-0.5 size-4 text-destructive" />
              CF Meet disabled this endpoint after {w.health.consecutiveFailures} consecutive failures. Fix the endpoint, then enable it again.
            </div>
          ) : null}
          <DefinitionList
            items={[
              ["Webhook ID", <Mono key="i">{w.webhookId}</Mono>],
              ["Status", <Badge key="s" tone={statusTone(w.status)} dot>{humanize(w.status)}</Badge>],
              ["Last success", formatTimestamp(w.health.lastSuccessAt)],
              ["Last failure", formatTimestamp(w.health.lastFailureAt)],
              ["Events", <span key="e" className="flex flex-wrap gap-1">{w.eventTypes.map((e) => <Badge key={e}>{e}</Badge>)}</span>],
            ]}
          />
          <div>
            <div className="mb-2 flex items-center justify-between gap-2">
              <h3 className="text-[13px] font-semibold">Deliveries</h3>
              <Select aria-label="Delivery status" className="w-44" value={statusFilter ?? ""} onChange={(e) => url.set({ dstatus: e.target.value || null })}>
                <option value="">All statuses</option>
                {DELIVERY_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {humanize(s)}
                  </option>
                ))}
              </Select>
            </div>
            <Card>
              {deliveries.isLoading ? (
                <TableSkeleton rows={4} cols={4} />
              ) : deliveries.error ? (
                <ErrorState error={deliveries.error} onRetry={() => deliveries.refetch()} />
              ) : listOf(deliveries.data).length === 0 ? (
                <EmptyState icon={Send} title="No deliveries yet" action={manage && w.status === "ACTIVE" ? <Button size="sm" onClick={() => test.mutate(undefined, { onError: toast.error })}>Send test event</Button> : undefined}>
                  Events sent to this endpoint are listed here with every attempt.
                </EmptyState>
              ) : (
                <ul className="divide-y divide-border">
                  {listOf(deliveries.data).map((d) => (
                    <DeliveryRow key={d.deliveryId} environment={environment} webhook={w} delivery={d} initiallyOpen={url.get("delivery") === d.deliveryId} canReplay={manage} />
                  ))}
                </ul>
              )}
            </Card>
          </div>
        </div>
      ) : null}
      <Dialog
        open={editing}
        onOpenChange={setEditing}
        title="Edit events"
        size="lg"
        footer={
          <>
            <Button onClick={() => setEditing(false)}>Cancel</Button>
            <Button variant="primary" disabled={!events.length} loading={update.isPending} onClick={() => update.mutate({ eventTypes: events }, { onError: toast.error, onSuccess: () => (toast.ok("Events saved"), setEditing(false)) })}>
              Save
            </Button>
          </>
        }
      >
        <EventPicker value={events} onChange={setEvents} />
      </Dialog>
      <ConfirmDialog
        open={confirm === "delete"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Delete endpoint?"
        description="No more events are sent to it. Pending retries are cancelled."
        danger
        confirmLabel="Delete"
        loading={remove.isPending}
        onConfirm={() => remove.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Endpoint deleted"), setConfirm(null), onClose()) })}
      />
      <ConfirmDialog
        open={confirm === "rotate"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Rotate signing secret?"
        description="A new secret is issued now. Update your server to accept it."
        confirmLabel="Rotate"
        loading={rotate.isPending}
        onConfirm={() =>
          rotate.mutate(undefined, {
            onError: toast.error,
            onSuccess: (r) => {
              setConfirm(null);
              setRotateKey(newIdempotencyKey());
              onSecret({ title: "Signing secret rotated", value: oneTimeSecret(r.signingSecret) });
            },
          })
        }
      />
    </Drawer>
  );
}

function DeliveryRow({ environment, webhook, delivery, initiallyOpen, canReplay }: { environment: Environment; webhook: ConsoleWebhook; delivery: WebhookDelivery; initiallyOpen: boolean; canReplay: boolean }) {
  const toast = useToast();
  const [open, setOpen] = React.useState(initiallyOpen);
  const attempts = useApi<{ items: WebhookAttempt[] }>(open ? { operation: "listWebhookDeliveryAttempts", path: { environmentId: environment.id, deliveryId: delivery.deliveryId } } : null);
  const replay = useApiMutation<void>(() => ({ operation: "replayEnvironmentWebhookDelivery", path: { environmentId: environment.id, deliveryId: delivery.deliveryId } }), { invalidate: ["listEnvironmentWebhookDeliveries"] });
  return (
    <li>
      <button type="button" className="flex w-full items-center gap-3 px-3 py-2.5 text-left text-[13px] hover:bg-hover" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        {open ? <ChevronDown className="size-3.5 text-muted-foreground" /> : <ChevronRight className="size-3.5 text-muted-foreground" />}
        <Tip content={DELIVERY_STATUS_HELP[delivery.status] ?? delivery.status}>
          <span>
            <Badge tone={statusTone(delivery.status)}>{humanize(delivery.status)}</Badge>
          </span>
        </Tip>
        <Mono className="min-w-0 flex-1 truncate">{delivery.eventType}</Mono>
        {delivery.lastHttpStatus != null ? <Badge tone={httpTone(delivery.lastHttpStatus)}>{delivery.lastHttpStatus}</Badge> : null}
        <span className="hidden text-xs text-muted-foreground sm:inline">{delivery.attemptCount} attempt{delivery.attemptCount === 1 ? "" : "s"}</span>
        <span className="text-xs text-muted-foreground">{formatRelative(delivery.createdAt)}</span>
      </button>
      {open ? (
        <div className="grid gap-3 bg-muted/30 px-9 py-3">
          <DefinitionList
            items={[
              ["Delivery ID", <Mono key="d">{delivery.deliveryId}</Mono>],
              ["Event ID", <Mono key="e">{delivery.eventId}</Mono>],
              ["Failure", delivery.failureCategory ? humanize(delivery.failureCategory) : "—"],
              ["Next attempt", formatTimestamp(delivery.nextAttemptAt)],
              ...(delivery.replayOf ? ([["Replay of", <Mono key="r">{delivery.replayOf}</Mono>]] as [React.ReactNode, React.ReactNode][]) : []),
            ]}
          />
          {attempts.isLoading ? (
            <Skeleton className="h-12" />
          ) : attempts.error ? (
            <ErrorState error={attempts.error} compact />
          ) : (
            <table className="w-full text-[12px]">
              <thead>
                <tr className="text-left text-muted-foreground">
                  <th className="py-1 font-medium">#</th>
                  <th className="py-1 font-medium">Started</th>
                  <th className="py-1 font-medium">HTTP</th>
                  <th className="py-1 font-medium">Outcome</th>
                  <th className="py-1 font-medium">Error</th>
                </tr>
              </thead>
              <tbody>
                {listOf(attempts.data).map((a) => (
                  <tr key={a.attemptNumber} className="border-t border-border">
                    <td className="py-1.5 tabular">{a.attemptNumber}</td>
                    <td className="py-1.5">{formatTimestamp(a.startedAt)}</td>
                    <td className="py-1.5">{a.httpStatus ?? "—"}</td>
                    <td className="py-1.5">
                      {a.outcome === "SUCCEEDED" ? <CheckCircle2 className="inline size-3.5 text-success" /> : null} {humanize(a.outcome)}
                    </td>
                    <td className="py-1.5 font-mono">{a.errorClass ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {canReplay && canReplayDelivery(webhook.status, delivery) ? (
            <Button size="sm" className="w-fit" loading={replay.isPending} onClick={() => replay.mutate(undefined, { onError: toast.error, onSuccess: () => toast.ok("Replay queued") })}>
              <RotateCw /> Replay
            </Button>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}
