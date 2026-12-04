"use client";

import { useInfiniteQuery } from "@tanstack/react-query";
import { CheckCircle2, LifeBuoy, Megaphone, Plus, Send } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import * as React from "react";

import { Avatar } from "@/components/shell/AppShell";
import { EmptyState, ErrorState, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog } from "@/components/ui/overlays";
import { Page, PageHeader, RequireEnvironment, Toolbar } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Field, Input, Mono, Select, Skeleton, Textarea, cn } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { formatRelative, formatTimestamp, humanize, statusTone } from "@/lib/partner/presentation";
import type { ChangelogEntry, DataPage, PlatformStatus, SupportTicket, TicketCategory, TicketMessage, TicketPriority, Workspace } from "@/lib/partner/types";
import { partnerClient, useSession } from "@/lib/session";

const STATES = ["OPEN", "WAITING_ON_PARTNER", "WAITING_ON_CF_MEET", "RESOLVED", "CLOSED"];
const STATE_LABEL: Record<string, string> = { OPEN: "Open", WAITING_ON_PARTNER: "Waiting on you", WAITING_ON_CF_MEET: "Waiting on CF Meet", RESOLVED: "Resolved", CLOSED: "Closed" };

export function SupportPage() {
  return <RequireEnvironment needs="workspace">{({ workspace }) => <Support workspace={workspace} />}</RequireEnvironment>;
}

function Support({ workspace }: { workspace: Workspace }) {
  const url = useUrlState();
  const router = useRouter();
  const state = url.get("state");
  const tickets = useApi<DataPage<SupportTicket>>({ operation: "listSupportTickets", path: { organizationId: workspace.id }, query: { state, limit: 100 } }, { poll: 60_000 });
  const columns: Column<SupportTicket>[] = [
    { key: "subject", header: "Subject", cell: (t) => <span className="font-medium">{t.subject}</span>, sort: (t) => t.subject.toLowerCase() },
    { key: "state", header: "Status", cell: (t) => <Badge tone={t.state === "WAITING_ON_PARTNER" ? "warn" : statusTone(t.state)} dot>{STATE_LABEL[t.state] ?? humanize(t.state)}</Badge>, sort: (t) => t.state },
    { key: "category", header: "Category", cell: (t) => humanize(t.category), sort: (t) => t.category, hideOnMobile: true },
    { key: "priority", header: "Priority", cell: (t) => <span className={t.priority === "URGENT" || t.priority === "HIGH" ? "font-medium" : "text-muted-foreground"}>{humanize(t.priority)}</span>, sort: (t) => ["LOW", "NORMAL", "HIGH", "URGENT"].indexOf(t.priority), hideOnMobile: true },
    { key: "updated", header: "Updated", cell: (t) => <span className="text-muted-foreground">{formatRelative(t.updatedAt)}</span>, sort: (t) => t.updatedAt, align: "right" },
  ];
  return (
    <Page wide>
      <PageHeader
        title="Support"
        description="Talk to CF Meet. Include a request ID from Logs to get help faster."
        actions={
          <Button variant="primary" onClick={() => url.set({ create: "1" })}>
            <Plus /> New ticket
          </Button>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
        <Card className="h-fit">
          <Toolbar>
            <Select aria-label="Status" className="w-48" value={state ?? ""} onChange={(e) => url.set({ state: e.target.value || null })}>
              <option value="">All tickets</option>
              {STATES.map((s) => (
                <option key={s} value={s}>
                  {STATE_LABEL[s]}
                </option>
              ))}
            </Select>
          </Toolbar>
          {tickets.isLoading ? (
            <TableSkeleton cols={5} />
          ) : tickets.error ? (
            <ErrorState error={tickets.error} onRetry={() => tickets.refetch()} />
          ) : (
            <DataTable
              caption="Support tickets"
              columns={columns}
              rows={listOf(tickets.data)}
              rowKey={(t) => t.id}
              sort={url.get("sort") ?? "-updated"}
              onSortChange={(s) => url.set({ sort: s })}
              onRowClick={(t) => router.push(`/support/${t.id}`)}
              empty={
                <EmptyState icon={LifeBuoy} title={state ? "No tickets with this status" : "No tickets yet"} action={<Button onClick={() => url.set({ create: "1" })}>New ticket</Button>}>
                  Questions about the API, go-live or your account — we&apos;re here.
                </EmptyState>
              }
            />
          )}
        </Card>
        <div className="grid h-fit gap-4">
          <StatusCard />
          <Changelog />
        </div>
      </div>
      <CreateTicketDialog workspace={workspace} open={url.get("create") === "1"} requestId={url.get("requestId")} onOpenChange={(o) => url.set({ create: o ? "1" : null, requestId: o ? url.get("requestId") : null })} />
    </Page>
  );
}

function StatusCard() {
  const q = useApi<PlatformStatus>({ operation: "getPlatformStatus" }, { poll: 120_000 });
  const s = q.data;
  return (
    <Card id="status">
      <CardHeader title="Platform status" />
      <div className="p-4 text-[13px]">
        {q.isLoading ? (
          <Skeleton className="h-10" />
        ) : q.error ? (
          <ErrorState error={q.error} compact />
        ) : s ? (
          <div className="grid gap-3">
            <p className="flex items-center gap-2 font-medium">
              <span className={cn("size-2.5 rounded-full", s.status === "OPERATIONAL" ? "bg-success" : s.status === "DEGRADED" ? "bg-warning" : "bg-destructive")} />
              {s.status === "OPERATIONAL" ? "All systems operational" : s.status === "DEGRADED" ? "Degraded performance" : "Service outage"}
            </p>
            {s.incidents.slice(0, 5).map((i) => (
              <div key={i.id} className="rounded-md border border-border p-2.5">
                <p className="font-medium">{i.title}</p>
                <p className="text-xs text-muted-foreground">
                  {humanize(i.status)} · started {formatRelative(i.startedAt)}
                  {i.resolvedAt ? ` · resolved ${formatRelative(i.resolvedAt)}` : ""}
                </p>
                {i.components.length ? <p className="mt-1 text-xs text-muted-foreground">{i.components.join(", ")}</p> : null}
              </div>
            ))}
          </div>
        ) : null}
      </div>
    </Card>
  );
}

function Changelog() {
  const q = useInfiniteQuery({
    queryKey: ["listChangelog"],
    queryFn: ({ pageParam }) => partnerClient.call<DataPage<ChangelogEntry>>({ operation: "listChangelog", query: { limit: 10, cursor: pageParam ?? undefined } }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor ?? null,
  });
  const items = (q.data?.pages ?? []).flatMap((p) => listOf(p));
  const tone = { FEATURE: "info", CHANGE: "muted", DEPRECATION: "warn", FIX: "ok" } as const;
  return (
    <Card>
      <CardHeader title="Changelog" />
      {q.isLoading ? (
        <div className="p-4">
          <Skeleton className="h-24" />
        </div>
      ) : q.error ? (
        <ErrorState error={q.error} />
      ) : items.length === 0 ? (
        <EmptyState icon={Megaphone} title="No updates yet" />
      ) : (
        <ul className="divide-y divide-border">
          {items.map((e) => (
            <li key={e.id} className="px-4 py-3">
              <div className="mb-1 flex items-center gap-2">
                <Badge tone={tone[e.kind]}>{humanize(e.kind)}</Badge>
                <span className="text-xs text-muted-foreground">{formatTimestamp(e.publishedAt)}</span>
              </div>
              <p className="text-[13px] font-medium">{e.title}</p>
              <p className="mt-0.5 line-clamp-4 whitespace-pre-wrap text-xs text-muted-foreground">{e.body}</p>
            </li>
          ))}
        </ul>
      )}
      {q.hasNextPage ? (
        <div className="border-t border-border p-2 text-center">
          <Button size="sm" variant="ghost" onClick={() => q.fetchNextPage()} loading={q.isFetchingNextPage}>
            Older updates
          </Button>
        </div>
      ) : null}
    </Card>
  );
}

function CreateTicketDialog({ workspace, open, requestId, onOpenChange }: { workspace: Workspace; open: boolean; requestId: string | null; onOpenChange: (o: boolean) => void }) {
  const c = useConsole();
  const toast = useToast();
  const router = useRouter();
  const [form, setForm] = React.useState({ subject: "", category: "TECHNICAL" as TicketCategory, priority: "NORMAL" as TicketPriority, body: "", requestId: "", attachProject: true });
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (open && requestId) setForm((f) => ({ ...f, requestId }));
  }, [open, requestId]);
  const create = useApiMutation<void, SupportTicket>(
    () => ({
      operation: "createSupportTicket",
      path: { organizationId: workspace.id },
      body: {
        subject: form.subject.trim(),
        category: form.category,
        priority: form.priority,
        body: form.body.trim(),
        ...(form.attachProject && c.project ? { projectId: c.project.id } : {}),
        ...(form.attachProject && c.environment ? { environmentId: c.environment.id } : {}),
        ...(form.requestId.trim() ? { requestId: form.requestId.trim() } : {}),
      },
      idempotencyKey: key,
    }),
    {
      invalidate: ["listSupportTickets"],
      onSuccess: (t) => {
        toast.ok("Ticket created", "CF Meet support will reply by email and here.");
        setForm({ subject: "", category: "TECHNICAL", priority: "NORMAL", body: "", requestId: "", attachProject: true });
        setKey(newIdempotencyKey());
        onOpenChange(false);
        router.push(`/support/${t.id}`);
      },
    },
  );
  const valid = form.subject.trim() && form.body.trim();
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="New support ticket"
      size="lg"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" disabled={!valid} loading={create.isPending} onClick={() => create.mutate(undefined, { onError: toast.error })}>
            Create ticket
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        <Field label="Subject" htmlFor="t-sub">
          <Input id="t-sub" value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} maxLength={200} autoFocus />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Category" htmlFor="t-cat">
            <Select id="t-cat" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value as TicketCategory })}>
              {(["TECHNICAL", "BILLING", "ACCOUNT", "GO_LIVE", "OTHER"] as const).map((v) => (
                <option key={v} value={v}>
                  {humanize(v)}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Priority" htmlFor="t-pri" hint={form.priority === "URGENT" ? "Production down or users blocked." : undefined}>
            <Select id="t-pri" value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value as TicketPriority })}>
              {(["LOW", "NORMAL", "HIGH", "URGENT"] as const).map((v) => (
                <option key={v} value={v}>
                  {humanize(v)}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <Field label="Describe the problem" htmlFor="t-body" hint="Never paste API keys or secrets.">
          <Textarea id="t-body" value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} rows={6} maxLength={10000} />
        </Field>
        <Field label="Request ID (optional)" htmlFor="t-req">
          <Input id="t-req" value={form.requestId} onChange={(e) => setForm({ ...form, requestId: e.target.value })} className="font-mono" />
        </Field>
        {c.project ? (
          <label className="flex items-center gap-2 text-[13px] text-muted-foreground">
            <input type="checkbox" checked={form.attachProject} onChange={(e) => setForm({ ...form, attachProject: e.target.checked })} />
            Attach project {c.project.displayName}
            {c.environment ? ` (${c.environment.displayName})` : ""}
          </label>
        ) : null}
      </div>
    </Dialog>
  );
}

export function TicketPage({ ticketId }: { ticketId: string }) {
  const toast = useToast();
  const { account } = useSession();
  const q = useApi<{ ticket: SupportTicket; messages: TicketMessage[] }>({ operation: "getSupportTicket", path: { ticketId } }, { poll: 30_000 });
  const [body, setBody] = React.useState("");
  const [closing, setClosing] = React.useState(false);
  const post = useApiMutation<void>(() => ({ operation: "postSupportTicketMessage", path: { ticketId }, body: { body: body.trim() } }), { invalidate: ["getSupportTicket", "listSupportTickets"], onSuccess: () => setBody("") });
  const close = useApiMutation<void>(() => ({ operation: "closeSupportTicket", path: { ticketId } }), { invalidate: ["getSupportTicket", "listSupportTickets"] });
  const t = q.data?.ticket;
  const closed = t?.state === "CLOSED";
  return (
    <Page>
      <div className="mb-1 text-[13px] text-muted-foreground">
        <Link href="/support" className="hover:text-foreground">
          Support
        </Link>{" "}
        /
      </div>
      {q.isLoading ? (
        <Skeleton className="h-64" />
      ) : q.error || !t ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <>
          <PageHeader
            title={t.subject}
            meta={<Badge tone={t.state === "WAITING_ON_PARTNER" ? "warn" : statusTone(t.state)} dot>{STATE_LABEL[t.state] ?? humanize(t.state)}</Badge>}
            description={
              <>
                {humanize(t.category)} · {humanize(t.priority)} priority · opened {formatTimestamp(t.createdAt)}
                {t.requestId ? (
                  <>
                    {" "}
                    · request <Mono>{t.requestId}</Mono>
                  </>
                ) : null}
              </>
            }
            actions={
              !closed ? (
                <Button onClick={() => setClosing(true)}>
                  <CheckCircle2 /> Close ticket
                </Button>
              ) : null
            }
          />
          <Card>
            <ol className="divide-y divide-border">
              {q.data!.messages.map((m) => (
                <li key={m.id} className={cn("flex gap-3 px-4 py-4", m.authorKind === "STAFF" && "bg-primary/[0.03]")}>
                  {m.authorKind === "STAFF" ? <span className="grid size-7 shrink-0 place-items-center rounded-full bg-primary text-[10px] font-semibold text-primary-foreground">CF</span> : <Avatar name={m.authorName} className="size-7" />}
                  <div className="min-w-0 flex-1">
                    <p className="text-[13px]">
                      <span className="font-medium">{m.authorKind === "STAFF" ? "CF Meet Support" : m.authorName === account?.displayName ? "You" : m.authorName}</span>{" "}
                      <span className="text-xs text-muted-foreground">{formatRelative(m.createdAt)}</span>
                    </p>
                    <p className="mt-1 whitespace-pre-wrap break-words text-[13px]">{m.body}</p>
                  </div>
                </li>
              ))}
            </ol>
            {!closed ? (
              <form
                className="grid gap-2 border-t border-border p-4"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (body.trim()) post.mutate(undefined, { onError: toast.error });
                }}
              >
                <Textarea
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  rows={4}
                  maxLength={10000}
                  aria-label="Reply"
                  placeholder="Write a reply… (Ctrl+Enter to send)"
                  onKeyDown={(e) => {
                    if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && body.trim()) post.mutate(undefined, { onError: toast.error });
                  }}
                />
                <div className="flex justify-end">
                  <Button variant="primary" type="submit" disabled={!body.trim()} loading={post.isPending}>
                    <Send /> Reply
                  </Button>
                </div>
              </form>
            ) : (
              <p className="border-t border-border px-4 py-3 text-[13px] text-muted-foreground">This ticket is closed. Open a new ticket if you need more help.</p>
            )}
          </Card>
        </>
      )}
      <ConfirmDialog open={closing} onOpenChange={setClosing} title="Close this ticket?" confirmLabel="Close ticket" loading={close.isPending} onConfirm={() => close.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Ticket closed"), setClosing(false)) })} />
    </Page>
  );
}
