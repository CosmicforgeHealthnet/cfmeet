"use client";

import { useInfiniteQuery } from "@tanstack/react-query";
import { Bell, Laptop, LogOut, ShieldCheck, ShieldOff } from "lucide-react";
import qrcode from "qrcode-generator";
import Link from "next/link";
import { useRouter } from "next/navigation";
import * as React from "react";

import { COUNTRIES } from "@/components/auth/countries";
import { CodeInput } from "@/components/auth/AuthFlow";
import { CopyButton, CopyField, EmptyState, ErrorState, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog } from "@/components/ui/overlays";
import { Page, PageHeader } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Checkbox, DefinitionList, Field, Input, Select, Switch } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation } from "@/lib/hooks";
import { listOf } from "@/lib/partner/client";
import { formatRelative, formatTimestamp, humanize, statusTone } from "@/lib/partner/presentation";
import type { DataPage, FiredAlert, PartnerAccount, PartnerSessionInfo, SecurityEvent, TotpEnrollment } from "@/lib/partner/types";
import { partnerClient, useSession } from "@/lib/session";

// ----------------------------------------------------------------------------- account

export function AccountPage() {
  const { account, setAccount } = useSession();
  const toast = useToast();
  const [form, setForm] = React.useState({ displayName: account?.displayName ?? "", companyName: account?.companyName ?? "", country: account?.country ?? "", website: account?.website ?? "" });
  const websiteBad = form.website !== "" && !/^https:\/\/\S+$/.test(form.website);
  const save = useApiMutation<Record<string, unknown>, PartnerAccount>((body) => ({ operation: "updatePartnerAccount", body }), { onSuccess: (a) => setAccount(a) });
  if (!account) return null;
  const dirty = form.displayName !== account.displayName || form.companyName !== account.companyName || (form.country || null) !== account.country || (form.website || null) !== account.website;
  return (
    <Page>
      <PageHeader title="Account" description="Your partner account. It is separate from any CF Meet app account." actions={<Button asChild><Link href="/account/security"><ShieldCheck /> Security</Link></Button>} />
      <Card className="mb-4">
        <CardHeader title="Profile" />
        <form
          className="grid gap-4 p-4"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(
              { displayName: form.displayName.trim(), companyName: form.companyName.trim(), country: form.country || null, website: form.website.trim() || null },
              { onError: toast.error, onSuccess: () => toast.ok("Profile saved") },
            );
          }}
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name" htmlFor="ac-name">
              <Input id="ac-name" value={form.displayName} onChange={(e) => setForm({ ...form, displayName: e.target.value })} maxLength={80} />
            </Field>
            <Field label="Company" htmlFor="ac-co">
              <Input id="ac-co" value={form.companyName} onChange={(e) => setForm({ ...form, companyName: e.target.value })} maxLength={120} />
            </Field>
            <Field label="Country" htmlFor="ac-country">
              <Select id="ac-country" value={form.country} onChange={(e) => setForm({ ...form, country: e.target.value })}>
                <option value="">—</option>
                {COUNTRIES.map(([code, name]) => (
                  <option key={code} value={code}>
                    {name}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Website" htmlFor="ac-web" error={websiteBad ? "Use a full https:// address." : null}>
              <Input id="ac-web" value={form.website} onChange={(e) => setForm({ ...form, website: e.target.value })} placeholder="https://" />
            </Field>
          </div>
          <DefinitionList
            items={[
              ["Email", account.email],
              ["Status", <Badge key="s" tone={statusTone(account.status)} dot>{humanize(account.status)}</Badge>],
              ["Member since", formatTimestamp(account.createdAt)],
              ["Last sign-in", formatTimestamp(account.lastSignInAt)],
            ]}
          />
          <div className="flex justify-end">
            <Button variant="primary" type="submit" disabled={!dirty || !form.displayName.trim() || !form.companyName.trim() || websiteBad} loading={save.isPending}>
              Save profile
            </Button>
          </div>
        </form>
      </Card>
      <Card>
        <CardHeader title="Email" />
        <label className="flex items-start gap-3 p-4 text-[13px]">
          <Switch
            className="mt-0.5"
            checked={account.weeklyDigest}
            onCheckedChange={(v) => save.mutate({ weeklyDigest: v }, { onError: toast.error, onSuccess: () => toast.ok(v ? "Weekly digest on" : "Weekly digest off") })}
            aria-label="Weekly digest"
          />
          <span>
            <span className="block font-medium">Weekly digest</span>
            <span className="text-muted-foreground">Every Monday: calls, errors, webhook health and anything that needs your attention, for workspaces you own or administer.</span>
          </span>
        </label>
      </Card>
    </Page>
  );
}

// ----------------------------------------------------------------------------- security

export function SecurityPage() {
  const toast = useToast();
  const router = useRouter();
  const { signOut } = useSession();
  const sessions = useApi<DataPage<PartnerSessionInfo>>({ operation: "listPartnerSessions" });
  const events = useInfiniteQuery({
    queryKey: ["listPartnerSecurityEvents"],
    queryFn: ({ pageParam }) => partnerClient.call<DataPage<SecurityEvent>>({ operation: "listPartnerSecurityEvents", query: { cursor: pageParam ?? undefined } }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor ?? null,
  });
  const revoke = useApiMutation<string>((id) => ({ operation: "revokePartnerSession", path: { sessionId: id } }), { invalidate: ["listPartnerSessions", "listPartnerSecurityEvents"] });
  const revokeOthers = useApiMutation<void>(() => ({ operation: "revokeOtherPartnerSessions" }), { invalidate: ["listPartnerSessions", "listPartnerSecurityEvents"] });
  const [confirmOthers, setConfirmOthers] = React.useState(false);
  const allEvents = (events.data?.pages ?? []).flatMap((p) => listOf(p));
  const lastMfa = allEvents.find((e) => e.type === "MFA_ENABLED" || e.type === "MFA_DISABLED");
  const mfaOn = lastMfa?.type === "MFA_ENABLED";

  const sessionCols: Column<PartnerSessionInfo>[] = [
    {
      key: "client",
      header: "Device",
      cell: (s) => (
        <span className="flex items-center gap-2">
          <Laptop className="size-4 text-muted-foreground" />
          {s.clientLabel ?? "Unknown device"}
          {s.current ? <Badge tone="ok">This device</Badge> : null}
        </span>
      ),
    },
    { key: "last", header: "Last active", cell: (s) => <span className="text-muted-foreground">{formatRelative(s.lastUsedAt ?? s.createdAt)}</span>, sort: (s) => s.lastUsedAt ?? s.createdAt },
    { key: "created", header: "Signed in", cell: (s) => <span className="text-muted-foreground">{formatTimestamp(s.createdAt)}</span>, sort: (s) => s.createdAt, hideOnMobile: true },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      align: "right",
      cell: (s) =>
        s.current ? (
          <Button
            size="sm"
            variant="ghost"
            onClick={async () => {
              await signOut();
              router.replace("/sign-in");
            }}
          >
            <LogOut /> Sign out
          </Button>
        ) : (
          <Button size="sm" variant="ghost" loading={revoke.isPending && revoke.variables === s.id} onClick={() => revoke.mutate(s.id, { onError: toast.error, onSuccess: () => toast.ok("Device signed out") })}>
            Sign out
          </Button>
        ),
    },
  ];

  return (
    <Page>
      <div className="mb-1 text-[13px] text-muted-foreground">
        <Link href="/account" className="hover:text-foreground">
          Account
        </Link>{" "}
        /
      </div>
      <PageHeader title="Security" description="Where you're signed in, two-step verification and recent security activity." />
      <TwoStep enabled={mfaOn} />
      <Card className="mb-4">
        <CardHeader title="Signed-in devices" actions={listOf(sessions.data).filter((s) => !s.current).length ? <Button size="sm" onClick={() => setConfirmOthers(true)}>Sign out other devices</Button> : null} />
        {sessions.isLoading ? <TableSkeleton rows={2} cols={3} /> : sessions.error ? <ErrorState error={sessions.error} onRetry={() => sessions.refetch()} /> : <DataTable caption="Sessions" columns={sessionCols} rows={listOf(sessions.data)} rowKey={(s) => s.id} />}
      </Card>
      <Card>
        <CardHeader title="Security activity" />
        {events.isLoading ? (
          <TableSkeleton rows={4} cols={3} />
        ) : events.error ? (
          <ErrorState error={events.error} onRetry={() => events.refetch()} />
        ) : allEvents.length === 0 ? (
          <EmptyState title="No activity yet" />
        ) : (
          <ul className="divide-y divide-border">
            {allEvents.map((e) => (
              <li key={e.id} className="flex items-center gap-3 px-4 py-2.5 text-[13px]">
                <Badge tone={e.type === "NEW_DEVICE" || e.type === "SUSPENDED" || e.type === "SIGNED_OUT_BY_HQ" || e.type === "MFA_DISABLED" ? "warn" : "muted"}>{humanize(e.type)}</Badge>
                <span className="flex-1 truncate text-muted-foreground">{e.clientLabel ?? ""}</span>
                <span className="text-xs text-muted-foreground">{formatTimestamp(e.occurredAt)}</span>
              </li>
            ))}
          </ul>
        )}
        {events.hasNextPage ? (
          <div className="border-t border-border p-2 text-center">
            <Button size="sm" variant="ghost" onClick={() => events.fetchNextPage()} loading={events.isFetchingNextPage}>
              Load more
            </Button>
          </div>
        ) : null}
      </Card>
      <ConfirmDialog open={confirmOthers} onOpenChange={setConfirmOthers} title="Sign out all other devices?" description="Every other browser is signed out now. This one stays signed in." confirmLabel="Sign out others" danger loading={revokeOthers.isPending} onConfirm={() => revokeOthers.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Other devices signed out"), setConfirmOthers(false)) })} />
    </Page>
  );
}

function qrDataUrl(text: string): string {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  return qr.createDataURL(5, 2);
}

function TwoStep({ enabled }: { enabled: boolean }) {
  const toast = useToast();
  const [enroll, setEnroll] = React.useState<TotpEnrollment | null>(null);
  const [code, setCode] = React.useState("");
  const [codes, setCodes] = React.useState<string[] | null>(null);
  const [saved, setSaved] = React.useState(false);
  const [disabling, setDisabling] = React.useState(false);
  const [disableCode, setDisableCode] = React.useState("");
  const start = useApiMutation<void, TotpEnrollment>(() => ({ operation: "startPartnerTotp" }), { onSuccess: (r) => setEnroll(r) });
  const confirm = useApiMutation<void, { recoveryCodes: string[] }>(() => ({ operation: "confirmPartnerTotp", body: { code } }), {
    invalidate: ["listPartnerSecurityEvents"],
    onSuccess: (r) => {
      setEnroll(null);
      setCode("");
      setCodes(r.recoveryCodes);
    },
  });
  const disable = useApiMutation<void>(() => ({ operation: "disablePartnerTotp", body: { code: disableCode.trim() } }), { invalidate: ["listPartnerSecurityEvents"], onSuccess: () => (toast.ok("Two-step verification turned off"), setDisabling(false), setDisableCode("")) });
  const qr = React.useMemo(() => (enroll ? qrDataUrl(enroll.otpauthUrl) : null), [enroll]);
  return (
    <Card className="mb-4">
      <CardHeader
        title="Two-step verification"
        description="Ask for a code from an authenticator app every time you sign in."
        actions={
          enabled ? (
            <span className="flex items-center gap-2">
              <Badge tone="ok" dot>On</Badge>
              <Button size="sm" variant="danger" onClick={() => setDisabling(true)}>
                <ShieldOff /> Turn off
              </Button>
            </span>
          ) : (
            <Button size="sm" variant="primary" loading={start.isPending} onClick={() => start.mutate(undefined, { onError: toast.error })}>
              <ShieldCheck /> Set up authenticator app
            </Button>
          )
        }
      />
      <Dialog
        open={Boolean(enroll)}
        onOpenChange={(o) => !o && (setEnroll(null), setCode(""))}
        title="Set up your authenticator app"
        footer={
          <>
            <Button onClick={() => setEnroll(null)}>Cancel</Button>
            <Button variant="primary" disabled={code.length !== 6} loading={confirm.isPending} onClick={() => confirm.mutate(undefined, { onError: toast.error })}>
              Turn on
            </Button>
          </>
        }
      >
        {enroll ? (
          <div className="grid gap-4 text-[13px]">
            <p>1. Scan this code with Google Authenticator, 1Password, Authy or similar.</p>
            {qr ? (
              // A data: URL generated locally from the otpauth URL; never sent anywhere.
              // eslint-disable-next-line @next/next/no-img-element
              <img src={qr} alt="QR code for your authenticator app" width={180} height={180} className="mx-auto rounded-md bg-white p-2" />
            ) : null}
            <div>
              <p className="mb-1 text-muted-foreground">Can&apos;t scan? Enter this key:</p>
              <CopyField value={enroll.secret} label="setup key" />
            </div>
            <p>2. Enter the 6-digit code it shows.</p>
            <CodeInput length={6} value={code} onChange={setCode} label="Authenticator code" />
          </div>
        ) : null}
      </Dialog>
      <Dialog
        open={Boolean(codes)}
        onOpenChange={(o) => !o && saved && (setCodes(null), setSaved(false))}
        title="Save your recovery codes"
        dismissible={false}
        footer={
          <Button variant="primary" disabled={!saved} onClick={() => (setCodes(null), setSaved(false))}>
            Done
          </Button>
        }
      >
        {codes ? (
          <div className="grid gap-3 text-[13px]">
            <p>Each code signs you in once if you lose your phone. <strong>You won&apos;t see them again.</strong></p>
            <div className="grid grid-cols-2 gap-1.5 rounded-md border border-border bg-muted/50 p-3 font-mono text-[13px]">
              {codes.map((c) => (
                <span key={c}>{c}</span>
              ))}
            </div>
            <div className="flex items-center gap-1 text-xs text-muted-foreground">
              Copy all <CopyButton value={codes.join("\n")} label="Copy recovery codes" small />
            </div>
            <label className="flex items-center gap-2">
              <Checkbox checked={saved} onCheckedChange={(v) => setSaved(v === true)} /> I saved my recovery codes
            </label>
          </div>
        ) : null}
      </Dialog>
      <ConfirmDialog open={disabling} onOpenChange={setDisabling} title="Turn off two-step verification?" description="Enter a code from your authenticator app or a recovery code." danger confirmLabel="Turn off" confirmDisabled={!disableCode.trim()} loading={disable.isPending} onConfirm={() => disable.mutate(undefined, { onError: toast.error })}>
        <Input value={disableCode} onChange={(e) => setDisableCode(e.target.value)} className="font-mono" aria-label="Code" autoComplete="one-time-code" />
      </ConfirmDialog>
    </Card>
  );
}

// ----------------------------------------------------------------------------- alerts

export function AlertsPage() {
  const c = useConsole();
  const org = c.workspace?.id;
  const q = useInfiniteQuery({
    queryKey: ["listAlerts", { organizationId: org }],
    queryFn: ({ pageParam }) => partnerClient.call<DataPage<FiredAlert>>({ operation: "listAlerts", path: { organizationId: org! }, query: { cursor: pageParam ?? undefined } }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor ?? null,
    enabled: Boolean(org),
    refetchInterval: 60_000,
  });
  const rows = (q.data?.pages ?? []).flatMap((p) => listOf(p));
  const envName = (id: string | null) => (id ? (c.environments.find((e) => e.id === id)?.displayName ?? id.slice(0, 8)) : "Workspace");
  const columns: Column<FiredAlert>[] = [
    { key: "state", header: "State", cell: (a) => (a.resolvedAt ? <Badge tone="ok">Resolved</Badge> : <Badge tone="bad" dot>Firing</Badge>), sort: (a) => (a.resolvedAt ? 1 : 0) },
    { key: "kind", header: "Rule", cell: (a) => humanize(a.kind), sort: (a) => a.kind },
    { key: "summary", header: "Summary", cell: (a) => <span className="block max-w-[440px] truncate">{a.summary}</span> },
    { key: "env", header: "Environment", cell: (a) => <span className="text-muted-foreground">{envName(a.environmentId)}</span>, hideOnMobile: true },
    { key: "fired", header: "Fired", cell: (a) => <span className="text-muted-foreground">{formatRelative(a.firedAt)}</span>, sort: (a) => a.firedAt, align: "right" },
  ];
  return (
    <Page>
      <PageHeader title="Alerts" description="Alerts fired by your rules. Owners and admins are emailed when one fires." actions={<Button asChild><Link href="/settings?tab=alerts">Edit rules</Link></Button>} />
      <Card>
        {!org ? (
          <EmptyState icon={Bell} title="Select a workspace" />
        ) : q.isLoading ? (
          <TableSkeleton cols={5} />
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : (
          <DataTable caption="Fired alerts" columns={columns} rows={rows} rowKey={(a) => a.id} empty={<EmptyState icon={Bell} title="No alerts have fired" action={<Button asChild size="sm"><Link href="/settings?tab=alerts">Set up alert rules</Link></Button>}>Turn on rules for error rate, limits, webhook failures and expiring keys.</EmptyState>} />
        )}
        {q.hasNextPage ? (
          <div className="border-t border-border p-2 text-center">
            <Button size="sm" variant="ghost" onClick={() => q.fetchNextPage()} loading={q.isFetchingNextPage}>
              Load more
            </Button>
          </div>
        ) : null}
      </Card>
    </Page>
  );
}
