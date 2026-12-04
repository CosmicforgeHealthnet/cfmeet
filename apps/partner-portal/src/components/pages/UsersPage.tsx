"use client";

import { useInfiniteQuery } from "@tanstack/react-query";
import { Ticket, UserRoundCog } from "lucide-react";
import * as React from "react";

import { EmptyState, ErrorState, SecretOnceDialog, TableSkeleton, useToast } from "@/components/ui/feedback";
import { Dialog } from "@/components/ui/overlays";
import { EnvBadge, Page, PageHeader, RequireEnvironment, Toolbar } from "@/components/ui/page";
import { Badge, Button, Card, Checkbox, Field, Input, Mono, Select } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { formatRelative, formatTimestamp, humanize, oneTimeSecret, statusTone, type OneTimeSecret } from "@/lib/partner/presentation";
import type { EndUser, Environment, Page as ListPage, UserWithToken } from "@/lib/partner/types";
import { partnerClient } from "@/lib/session";

export function UsersPage() {
  return <RequireEnvironment>{({ environment }) => <Users environment={environment} />}</RequireEnvironment>;
}

function Users({ environment }: { environment: Environment }) {
  const c = useConsole();
  const url = useUrlState();
  const q = useInfiniteQuery({
    queryKey: ["listEnvironmentUsers", { environmentId: environment.id }],
    queryFn: ({ pageParam }) => partnerClient.call<ListPage<EndUser>>({ operation: "listEnvironmentUsers", path: { environmentId: environment.id }, query: { limit: 100, cursor: pageParam ?? undefined } }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor ?? null,
  });
  const search = (url.get("q") ?? "").toLowerCase();
  const rows = (q.data?.pages ?? []).flatMap((p) => listOf(p)).filter((u) => !search || u.externalId.toLowerCase().includes(search) || (u.displayName ?? "").toLowerCase().includes(search));
  const [token, setToken] = React.useState<{ value: OneTimeSecret; expiresAt: string } | null>(null);
  const sandbox = environment.kind !== "PRODUCTION";
  const canIssue = c.can("UserTokensIssue") && sandbox;

  const columns: Column<EndUser>[] = [
    { key: "name", header: "User", cell: (u) => <span className="font-medium">{u.displayName ?? <span className="text-muted-foreground">No name</span>}</span>, sort: (u) => (u.displayName ?? "").toLowerCase() },
    { key: "external", header: "Your user ID", cell: (u) => <Mono>{u.externalId}</Mono>, sort: (u) => u.externalId },
    { key: "status", header: "Status", cell: (u) => <Badge tone={statusTone(u.status)} dot>{humanize(u.status)}</Badge>, sort: (u) => u.status },
    { key: "id", header: "CF Meet ID", cell: (u) => <Mono className="text-muted-foreground">{u.id.slice(0, 8)}</Mono>, hideOnMobile: true },
    { key: "created", header: "Created", cell: (u) => <span className="text-muted-foreground">{formatRelative(u.createdAt)}</span>, sort: (u) => u.createdAt ?? "", align: "right" },
  ];

  return (
    <Page wide>
      <PageHeader
        title="Users"
        meta={<EnvBadge env={environment} />}
        description="Your end users, created by your server with POST /v1/users/tokens. They sign in to CF Meet features with short-lived user tokens."
        actions={
          canIssue ? (
            <Button variant="primary" onClick={() => url.set({ token: "1" })}>
              <Ticket /> Generate test token
            </Button>
          ) : null
        }
      />
      <Card>
        <Toolbar>
          <Input aria-label="Search users" placeholder="Search name or your user ID" className="w-72" defaultValue={url.get("q") ?? ""} onChange={(e) => url.set({ q: e.target.value || null })} />
        </Toolbar>
        {q.isLoading ? (
          <TableSkeleton cols={5} />
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : (
          <DataTable
            caption="End users"
            columns={columns}
            rows={rows}
            rowKey={(u) => u.id}
            sort={url.get("sort")}
            onSortChange={(s) => url.set({ sort: s })}
            empty={
              <EmptyState icon={UserRoundCog} title={search ? "No users match" : "No users yet"} action={canIssue && !search ? <Button onClick={() => url.set({ token: "1" })}>Generate a test token</Button> : undefined}>
                {search ? "Try another search." : "Users appear when your server issues their first user token. In Sandbox you can create one here to try the SDKs."}
              </EmptyState>
            }
          />
        )}
        {q.hasNextPage ? (
          <div className="border-t border-border p-2 text-center">
            <Button size="sm" variant="ghost" onClick={() => q.fetchNextPage()} loading={q.isFetchingNextPage}>
              Load more
            </Button>
          </div>
        ) : null}
      </Card>
      <TestTokenDialog environment={environment} open={url.get("token") === "1"} onOpenChange={(o) => url.set({ token: o ? "1" : null })} onIssued={(r) => setToken({ value: oneTimeSecret(r.token), expiresAt: r.expiresAt })} />
      <SecretOnceDialog open={Boolean(token)} onClose={() => setToken(null)} title="Test user token" secret={token?.value ?? null} label="user token">
        <p className="text-xs text-muted-foreground">Expires {token ? formatTimestamp(token.expiresAt) : ""}. Paste it into an SDK sample app to sign in as this test user.</p>
      </SecretOnceDialog>
    </Page>
  );
}

function TestTokenDialog({ environment, open, onOpenChange, onIssued }: { environment: Environment; open: boolean; onOpenChange: (o: boolean) => void; onIssued: (r: UserWithToken) => void }) {
  const toast = useToast();
  const [externalId, setExternalId] = React.useState("test-user-1");
  const [displayName, setDisplayName] = React.useState("Test User");
  const [msg, setMsg] = React.useState({ read: true, send: true });
  const [callReceive, setCallReceive] = React.useState(true);
  const [ttl, setTtl] = React.useState("3600");
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const valid = /^[!-~]{1,128}$/.test(externalId);
  const issue = useApiMutation<void, UserWithToken>(
    () => ({
      operation: "issueTestUserToken",
      path: { environmentId: environment.id },
      body: {
        externalId,
        ...(displayName.trim() ? { displayName: displayName.trim() } : {}),
        grants: {
          ...(msg.read || msg.send ? { msg: [...(msg.read ? ["read"] : []), ...(msg.send ? ["send"] : [])] } : {}),
          ...(callReceive ? { call: ["receive"] } : {}),
        },
        ttlSeconds: Number(ttl),
      },
      idempotencyKey: key,
    }),
    {
      invalidate: ["listEnvironmentUsers"],
      onSuccess: (r) => {
        setKey(newIdempotencyKey());
        onOpenChange(false);
        onIssued(r);
      },
    },
  );
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Generate a test user token"
      description="Sandbox only. Creates the user if needed and returns a short-lived token, shown once."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" disabled={!valid} loading={issue.isPending} onClick={() => issue.mutate(undefined, { onError: toast.error })}>
            Generate token
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Your user ID" htmlFor="tt-ext" error={valid ? null : "1–128 visible ASCII characters."}>
            <Input id="tt-ext" value={externalId} onChange={(e) => setExternalId(e.target.value)} className="font-mono" />
          </Field>
          <Field label="Display name" htmlFor="tt-name">
            <Input id="tt-name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={64} />
          </Field>
        </div>
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-xs font-medium">Grants</legend>
          <label className="flex items-center gap-2 text-[13px]">
            <Checkbox checked={msg.read} onCheckedChange={(v) => setMsg((m) => ({ ...m, read: v === true }))} /> Read messages
          </label>
          <label className="flex items-center gap-2 text-[13px]">
            <Checkbox checked={msg.send} onCheckedChange={(v) => setMsg((m) => ({ ...m, send: v === true }))} /> Send messages
          </label>
          <label className="flex items-center gap-2 text-[13px]">
            <Checkbox checked={callReceive} onCheckedChange={(v) => setCallReceive(v === true)} /> Receive calls
          </label>
        </fieldset>
        <Field label="Lifetime" htmlFor="tt-ttl">
          <Select id="tt-ttl" value={ttl} onChange={(e) => setTtl(e.target.value)}>
            <option value="900">15 minutes</option>
            <option value="3600">1 hour</option>
            <option value="28800">8 hours</option>
            <option value="86400">24 hours</option>
          </Select>
        </Field>
      </div>
    </Dialog>
  );
}
