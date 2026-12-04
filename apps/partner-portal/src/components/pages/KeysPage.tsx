"use client";

import { useQueries, useQueryClient } from "@tanstack/react-query";
import { Gift, KeyRound, MoreHorizontal, Pause, Play, Plus, RotateCw, Ban, Gauge } from "lucide-react";
import Link from "next/link";
import * as React from "react";

import { EmptyState, ErrorState, SecretOnceDialog, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog, Drawer, Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@/components/ui/overlays";
import { EnvBadge, Page, PageHeader, RequireEnvironment, Toolbar } from "@/components/ui/page";
import { Badge, Button, Card, DefinitionList, Field, Input, Mono, Select, Tip } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { credentialActions, expiryFromLocalInput, formatNumber, formatRelative, formatTimestamp, humanize, isUnused, oneTimeSecret, statusTone, type OneTimeSecret } from "@/lib/partner/presentation";
import type { Credential, CredentialDeliveryList, Environment, IssuedCredential, Page as ListPage, ServiceAccount } from "@/lib/partner/types";
import { useConsole } from "@/lib/console";
import { partnerClient } from "@/lib/session";

export function KeysPage() {
  return <RequireEnvironment>{({ environment }) => <Keys environment={environment} />}</RequireEnvironment>;
}

type Row = Credential & { serviceAccountName: string };

function Keys({ environment }: { environment: Environment }) {
  const c = useConsole();
  const url = useUrlState();
  const qc = useQueryClient();
  const env = environment.id;
  const accounts = useApi<ListPage<ServiceAccount>>({ operation: "listServiceAccounts", path: { environmentId: env }, query: { limit: 100 } });
  const sas = listOf(accounts.data);
  const creds = useQueries({
    queries: sas.map((sa) => ({
      queryKey: ["listCredentials", { environmentId: env, serviceAccountId: sa.id }, { limit: 100 }],
      queryFn: () => partnerClient.call<ListPage<Credential>>({ operation: "listCredentials", path: { environmentId: env, serviceAccountId: sa.id }, query: { limit: 100 } }),
    })),
  });
  const loading = accounts.isLoading || creds.some((q) => q.isLoading);
  const error = accounts.error ?? creds.find((q) => q.error)?.error;
  const showRevoked = url.get("revoked") === "1";
  const search = (url.get("q") ?? "").toLowerCase();
  const rows: Row[] = React.useMemo(
    () =>
      creds
        .flatMap((q, i) => listOf(q.data).map((k) => ({ ...k, serviceAccountName: sas[i]?.name ?? "" })))
        .filter((k) => showRevoked || (k.effectiveState !== "REVOKED" && k.status !== "REVOKED" && k.effectiveState !== "SUPERSEDED"))
        .filter((k) => !search || [k.label, k.publicId, k.masked, k.serviceAccountName].some((v) => v?.toLowerCase().includes(search))),
    [creds, sas, showRevoked, search],
  );
  const selected = rows.find((r) => r.id === url.get("key")) ?? null;
  const [secret, setSecret] = React.useState<{ title: string; value: OneTimeSecret } | null>(null);
  const manage = c.can("CredentialsManage");

  const refresh = () => void qc.invalidateQueries({ queryKey: ["listCredentials"] });

  const columns: Column<Row>[] = [
    {
      key: "label",
      header: "Key",
      cell: (k) => (
        <div className="min-w-0">
          <p className="truncate font-medium">{k.label || "Untitled key"}</p>
          <Mono className="text-muted-foreground">{k.masked ?? k.publicId ?? k.id.slice(0, 8)}</Mono>
        </div>
      ),
      sort: (k) => (k.label ?? "").toLowerCase(),
    },
    {
      key: "state",
      header: "Status",
      cell: (k) => (
        <span className="flex flex-wrap gap-1">
          <Badge tone={statusTone(k.effectiveState ?? k.status)} dot>
            {humanize(k.effectiveState ?? k.status)}
          </Badge>
          {k.expiringSoon ? <Badge tone="warn">Expiring soon</Badge> : null}
          {isUnused(k) && k.effectiveState === "ACTIVE" ? (
            <Tip content="No requests with this key for 30+ days. Consider revoking it.">
              <span>
                <Badge tone="muted">Unused 30+ days</Badge>
              </span>
            </Tip>
          ) : null}
        </span>
      ),
      sort: (k) => k.effectiveState ?? "",
    },
    { key: "sa", header: "Service account", cell: (k) => <Mono className="text-muted-foreground">{k.serviceAccountName}</Mono>, hideOnMobile: true, sort: (k) => k.serviceAccountName },
    { key: "used", header: "Last used", cell: (k) => <span className="text-muted-foreground">{(k.lastUsedAt ?? k.lastAuthenticatedAt) ? formatRelative(k.lastUsedAt ?? k.lastAuthenticatedAt) : "Never"}</span>, sort: (k) => k.lastUsedAt ?? k.lastAuthenticatedAt ?? "" },
    { key: "expires", header: "Expires", cell: (k) => <span className="text-muted-foreground">{k.expiresAt ? formatTimestamp(k.expiresAt) : "Never"}</span>, hideOnMobile: true, sort: (k) => k.expiresAt ?? "9999" },
    { key: "created", header: "Created", cell: (k) => <span className="text-muted-foreground">{formatRelative(k.createdAt)}</span>, sort: (k) => k.createdAt ?? "", align: "right", hideOnMobile: true },
    { key: "actions", header: <span className="sr-only">Actions</span>, cell: (k) => (manage ? <KeyActions credential={k} environment={environment} onSecret={setSecret} onChanged={refresh} /> : null), align: "right" },
  ];

  return (
    <Page wide>
      <PageHeader
        title="API keys"
        meta={<EnvBadge env={environment} />}
        description="Server-side keys for this environment. A key's secret is shown once; CF Meet stores only a hash."
        actions={
          manage ? (
            <Button variant="primary" onClick={() => url.set({ create: "1" })}>
              <Plus /> Create API key
            </Button>
          ) : null
        }
      />
      <Deliveries environment={environment} onSecret={setSecret} />
      <Card>
        <Toolbar>
          <Input aria-label="Search keys" placeholder="Search label or prefix" className="w-60" defaultValue={url.get("q") ?? ""} onChange={(e) => url.set({ q: e.target.value || null })} />
          <label className="text-[13px] text-muted-foreground">
            <input type="checkbox" className="mr-1.5 align-middle" checked={showRevoked} onChange={(e) => url.set({ revoked: e.target.checked ? "1" : null })} />
            Show revoked and superseded
          </label>
        </Toolbar>
        {loading ? (
          <TableSkeleton cols={6} />
        ) : error ? (
          <ErrorState error={error} onRetry={() => (accounts.refetch(), refresh())} />
        ) : (
          <DataTable
            caption="API keys"
            columns={columns}
            rows={rows}
            rowKey={(k) => k.id}
            selectedKey={selected?.id}
            sort={url.get("sort")}
            onSortChange={(s) => url.set({ sort: s })}
            onRowClick={(k) => url.set({ key: k.id })}
            empty={
              <EmptyState icon={KeyRound} title={search ? "No keys match" : "No API keys yet"} action={manage && !search ? <Button variant="primary" onClick={() => url.set({ create: "1" })}>Create API key</Button> : undefined}>
                {search ? "Try another search." : "Create a key, keep it on your server, and make your first call."}
              </EmptyState>
            }
          />
        )}
      </Card>
      <CreateKeyDialog
        environment={environment}
        accounts={sas}
        open={url.get("create") === "1"}
        onOpenChange={(o) => url.set({ create: o ? "1" : null })}
        onCreated={(issued) => {
          refresh();
          void accounts.refetch();
          setSecret({ title: "API key created", value: oneTimeSecret(issued.secret) });
        }}
      />
      <KeyDrawer credential={selected} onClose={() => url.set({ key: null })} />
      <SecretOnceDialog open={Boolean(secret)} onClose={() => setSecret(null)} title={secret?.title ?? ""} secret={secret?.value ?? null} label="API key" />
    </Page>
  );
}

function Deliveries({ environment, onSecret }: { environment: Environment; onSecret: (s: { title: string; value: OneTimeSecret }) => void }) {
  const toast = useToast();
  const q = useApi<CredentialDeliveryList>({ operation: "listCredentialDeliveries", path: { environmentId: environment.id } });
  const reveal = useApiMutation<string, IssuedCredential>((ref) => ({ operation: "revealCredentialDelivery", path: { environmentId: environment.id, deliveryRef: ref } }), {
    invalidate: ["listCredentialDeliveries", "listCredentials"],
  });
  const items = q.data?.items ?? [];
  if (!items.length) return null;
  return (
    <Card className="mb-4 border-primary/30">
      <div className="flex items-center gap-2 border-b border-border px-4 py-3">
        <Gift className="size-4 text-primary" />
        <p className="text-sm font-semibold">Keys issued to you by CF Meet</p>
      </div>
      <ul className="divide-y divide-border">
        {items.map((d) => (
          <li key={d.deliveryRef} className="flex flex-wrap items-center gap-3 px-4 py-2.5 text-[13px]">
            <Mono>{d.publicId}</Mono>
            <span className="flex-1 text-xs text-muted-foreground">Reveal once before {formatTimestamp(d.expiresAt)}</span>
            <Button size="sm" variant="primary" loading={reveal.isPending && reveal.variables === d.deliveryRef} onClick={() => reveal.mutate(d.deliveryRef, { onError: toast.error, onSuccess: (r) => onSecret({ title: "Key revealed", value: oneTimeSecret(r.secret) }) })}>
              Reveal key
            </Button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function KeyActions({ credential, environment, onSecret, onChanged }: { credential: Credential; environment: Environment; onSecret: (s: { title: string; value: OneTimeSecret }) => void; onChanged: () => void }) {
  const toast = useToast();
  const actions = credentialActions(credential);
  const [dialog, setDialog] = React.useState<null | "rotate" | "revoke" | "suspend" | "limits">(null);
  const [overlap, setOverlap] = React.useState("60");
  const [perMinute, setPerMinute] = React.useState(credential.limits?.apiRequestsPerMinute?.toString() ?? "");
  const [perDay, setPerDay] = React.useState(credential.limits?.apiRequestsPerDay?.toString() ?? "");
  const [rotateKey] = React.useState(() => newIdempotencyKey());
  const path = { environmentId: environment.id, credentialId: credential.id };
  const run = useApiMutation<"rotate" | "revoke" | "suspend" | "resume" | "limits", IssuedCredential | unknown>((kind) => {
    switch (kind) {
      case "rotate":
        return { operation: "rotateCredential", path, body: { overlapMinutes: Math.max(0, Number(overlap) || 0) }, idempotencyKey: rotateKey };
      case "revoke":
        return { operation: "revokeCredential", path };
      case "suspend":
        return { operation: "suspendCredential", path, body: {} };
      case "resume":
        return { operation: "resumeCredential", path };
      default:
        return { operation: "putCredentialLimits", path, body: { apiRequestsPerMinute: perMinute ? Number(perMinute) : null, apiRequestsPerDay: perDay ? Number(perDay) : null } };
    }
  });
  const go = (kind: "rotate" | "revoke" | "suspend" | "resume" | "limits") =>
    run.mutate(kind, {
      onError: toast.error,
      onSuccess: (result) => {
        onChanged();
        setDialog(null);
        if (kind === "rotate") onSecret({ title: "Key rotated", value: oneTimeSecret((result as IssuedCredential).secret) });
        else toast.ok(kind === "limits" ? "Limits saved" : `Key ${kind === "resume" ? "resumed" : `${kind}d`}`);
      },
    });
  if (!actions.rotate && !actions.revoke && !actions.resume) return null;
  return (
    <span onClick={(e) => e.stopPropagation()}>
      <Menu>
        <MenuTrigger asChild>
          <Button size="iconSm" variant="ghost" aria-label={`Actions for ${credential.label ?? "key"}`}>
            <MoreHorizontal />
          </Button>
        </MenuTrigger>
        <MenuContent>
          {actions.rotate ? (
            <MenuItem onSelect={() => setDialog("rotate")}>
              <RotateCw /> Rotate
            </MenuItem>
          ) : null}
          <MenuItem onSelect={() => setDialog("limits")}>
            <Gauge /> Set limits
          </MenuItem>
          {actions.suspend ? (
            <MenuItem onSelect={() => setDialog("suspend")}>
              <Pause /> Suspend
            </MenuItem>
          ) : null}
          {actions.resume ? (
            <MenuItem onSelect={() => go("resume")}>
              <Play /> Resume
            </MenuItem>
          ) : null}
          {actions.revoke ? (
            <>
              <MenuSeparator />
              <MenuItem danger onSelect={() => setDialog("revoke")}>
                <Ban /> Revoke
              </MenuItem>
            </>
          ) : null}
        </MenuContent>
      </Menu>
      <ConfirmDialog open={dialog === "rotate"} onOpenChange={(o) => !o && setDialog(null)} title="Rotate key?" description="A new secret is issued. The old one keeps working for the overlap you choose, so you can deploy without downtime." confirmLabel="Rotate" loading={run.isPending} onConfirm={() => go("rotate")}>
        <Field label="Overlap (minutes)" htmlFor={`ov-${credential.id}`} hint="0 stops the old secret immediately.">
          <Input id={`ov-${credential.id}`} type="number" min={0} value={overlap} onChange={(e) => setOverlap(e.target.value)} />
        </Field>
      </ConfirmDialog>
      <ConfirmDialog open={dialog === "suspend"} onOpenChange={(o) => !o && setDialog(null)} title="Suspend key?" description="Requests with this key are refused until you resume it." confirmLabel="Suspend" danger loading={run.isPending} onConfirm={() => go("suspend")} />
      <ConfirmDialog open={dialog === "revoke"} onOpenChange={(o) => !o && setDialog(null)} title="Revoke key?" description="Revoking is permanent. Requests with this key fail immediately." confirmLabel="Revoke key" danger loading={run.isPending} onConfirm={() => go("revoke")} />
      <ConfirmDialog open={dialog === "limits"} onOpenChange={(o) => !o && setDialog(null)} title="Per-key limits" description="Lower this key's limits below the environment's. Leave empty to inherit." confirmLabel="Save limits" loading={run.isPending} onConfirm={() => go("limits")}>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Requests / minute" htmlFor={`pm-${credential.id}`}>
            <Input id={`pm-${credential.id}`} type="number" min={0} value={perMinute} onChange={(e) => setPerMinute(e.target.value)} />
          </Field>
          <Field label="Requests / day" htmlFor={`pd-${credential.id}`}>
            <Input id={`pd-${credential.id}`} type="number" min={0} value={perDay} onChange={(e) => setPerDay(e.target.value)} />
          </Field>
        </div>
      </ConfirmDialog>
    </span>
  );
}

function CreateKeyDialog({ environment, accounts, open, onOpenChange, onCreated }: { environment: Environment; accounts: ServiceAccount[]; open: boolean; onOpenChange: (o: boolean) => void; onCreated: (issued: IssuedCredential) => void }) {
  const toast = useToast();
  const active = accounts.filter((a) => a.status === "ACTIVE");
  const [label, setLabel] = React.useState("");
  const [sa, setSa] = React.useState<string>("");
  const [newSa, setNewSa] = React.useState("default");
  const [expiry, setExpiry] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [keys, setKeys] = React.useState(() => ({ sa: newIdempotencyKey(), key: newIdempotencyKey() }));
  const exp = expiryFromLocalInput(expiry);
  const creatingSa = !active.length || sa === "__new";
  const saValid = !creatingSa || /^[a-z0-9][a-z0-9-]{0,62}$/.test(newSa);
  const chosen = sa || active[0]?.id || "";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!exp.ok || !saValid) return;
    setBusy(true);
    try {
      let serviceAccountId = chosen;
      if (creatingSa || !serviceAccountId) {
        const created = await partnerClient.call<ServiceAccount>({ operation: "createServiceAccount", path: { environmentId: environment.id }, body: { name: newSa }, idempotencyKey: keys.sa });
        serviceAccountId = created.id;
      }
      const issued = await partnerClient.call<IssuedCredential>({
        operation: "createCredential",
        path: { environmentId: environment.id, serviceAccountId },
        body: { ...(label.trim() ? { label: label.trim() } : {}), ...(exp.iso ? { expiresAt: exp.iso } : {}) },
        idempotencyKey: keys.key,
      });
      setLabel("");
      setExpiry("");
      setKeys({ sa: newIdempotencyKey(), key: newIdempotencyKey() });
      onOpenChange(false);
      onCreated(issued);
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Create API key"
      description={<>For the <strong>{environment.displayName}</strong> environment. Use it only on your server.</>}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" type="submit" form="create-key" loading={busy} disabled={!exp.ok || !saValid}>
            Create key
          </Button>
        </>
      }
    >
      <form id="create-key" className="grid gap-3" onSubmit={submit}>
        <Field label="Label" htmlFor="k-label" hint="Where the key is used, e.g. “api-server prod”.">
          <Input id="k-label" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={100} autoFocus />
        </Field>
        <Field label="Service account" htmlFor="k-sa" hint="Keys belong to a service account (one per backend is a good default).">
          <Select id="k-sa" value={active.length ? sa || active[0].id : "__new"} onChange={(e) => setSa(e.target.value)}>
            {active.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
            <option value="__new">New service account…</option>
          </Select>
        </Field>
        {creatingSa ? (
          <Field label="New service account name" htmlFor="k-newsa" error={saValid ? null : "Lowercase letters, digits and dashes."}>
            <Input id="k-newsa" value={newSa} onChange={(e) => setNewSa(e.target.value)} maxLength={63} className="font-mono" />
          </Field>
        ) : null}
        <Field label="Expires (optional)" htmlFor="k-exp" error={exp.ok ? null : exp.reason} hint="Leave empty for no expiry (your workspace policy may cap it).">
          <Input id="k-exp" type="datetime-local" value={expiry} onChange={(e) => setExpiry(e.target.value)} />
        </Field>
      </form>
    </Dialog>
  );
}

function KeyDrawer({ credential, onClose }: { credential: Row | null; onClose: () => void }) {
  const k = credential;
  return (
    <Drawer open={Boolean(k)} onOpenChange={(o) => !o && onClose()} title={k?.label || "API key"} description={k ? <Mono>{k.masked ?? k.publicId}</Mono> : undefined}>
      {k ? (
        <div className="grid gap-6">
          <DefinitionList
            items={[
              ["Status", <Badge key="s" tone={statusTone(k.effectiveState ?? k.status)} dot>{humanize(k.effectiveState ?? k.status)}</Badge>],
              ["Key ID", <Mono key="i">{k.id}</Mono>],
              ["Prefix", <Mono key="p">{k.publicId ?? "—"}</Mono>],
              ["Service account", <Mono key="sa">{k.serviceAccountName}</Mono>],
              ["Scopes", k.scopes?.length ? <span key="sc" className="flex flex-wrap gap-1">{k.scopes.map((s) => <Badge key={s}>{s}</Badge>)}</span> : "Project default"],
              ["Last used", (k.lastUsedAt ?? k.lastAuthenticatedAt) ? formatTimestamp(k.lastUsedAt ?? k.lastAuthenticatedAt) : "Never"],
              ["Expires", k.expiresAt ? formatTimestamp(k.expiresAt) : "Never"],
              ["Created", formatTimestamp(k.createdAt)],
              ["Requests / minute", k.limits?.apiRequestsPerMinute != null ? formatNumber(k.limits.apiRequestsPerMinute) : "Inherited"],
              ["Requests / day", k.limits?.apiRequestsPerDay != null ? formatNumber(k.limits.apiRequestsPerDay) : "Inherited"],
              ...(k.supersededByCredentialId ? ([["Superseded by", <Mono key="sb">{k.supersededByCredentialId}</Mono>]] as [React.ReactNode, React.ReactNode][]) : []),
              ...(k.supersessionValidUntil ? ([["Old secret valid until", formatTimestamp(k.supersessionValidUntil)]] as [React.ReactNode, React.ReactNode][]) : []),
            ]}
          />
          <Button size="sm" asChild className="w-fit">
            <Link href={`/logs?key=${k.id}`}>View this key&apos;s requests</Link>
          </Button>
        </div>
      ) : null}
    </Drawer>
  );
}
