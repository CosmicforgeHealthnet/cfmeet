"use client";

import { Crown, LogOut, Mail, MoreHorizontal, Plus, RotateCw, UserMinus, Users, XCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import * as React from "react";

import { Avatar } from "@/components/shell/AppShell";
import { CopyField, EmptyState, ErrorState, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog, Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@/components/ui/overlays";
import { Page, PageHeader, RequireEnvironment, Tabs } from "@/components/ui/page";
import { Badge, Button, Card, Field, Input, Select } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { PORTAL_ORIGIN } from "@/lib/partner/config";
import { memberActions, ROLE_DESCRIPTIONS } from "@/lib/partner/permissions";
import { formatRelative, humanize, statusTone } from "@/lib/partner/presentation";
import { ROLES, type Invitation, type InvitationWithToken, type Member, type Page as ListPage, type Role, type Workspace } from "@/lib/partner/types";
import { useSession } from "@/lib/session";

export function TeamPage() {
  return <RequireEnvironment needs="workspace">{({ workspace }) => <Team workspace={workspace} />}</RequireEnvironment>;
}

function Team({ workspace }: { workspace: Workspace }) {
  const c = useConsole();
  const url = useUrlState();
  const { account } = useSession();
  const tab = url.get("tab") ?? "members";
  const members = useApi<ListPage<Member>>({ operation: "listMembers", path: { organizationId: workspace.id }, query: { limit: 100 } });
  const invitations = useApi<ListPage<Invitation>>(c.can("MembersManage") ? { operation: "listInvitations", path: { organizationId: workspace.id }, query: { limit: 100 } } : null);
  const active = listOf(members.data).filter((m) => m.status === "ACTIVE");
  const pending = listOf(invitations.data).filter((i) => i.status === "PENDING");
  const owners = active.filter((m) => m.role === "OWNER").length;
  const me = active.find((m) => (account?.email && m.email?.toLowerCase() === account.email.toLowerCase()) || m.userId === account?.id) ?? null;

  const columns: Column<Member>[] = [
    {
      key: "name",
      header: "Member",
      cell: (m) => (
        <span className="flex items-center gap-2.5">
          <Avatar name={m.displayName ?? m.email ?? "?"} className="size-7" />
          <span className="min-w-0">
            <span className="block truncate font-medium">
              {m.displayName ?? "CF Meet member"} {me?.id === m.id ? <span className="text-xs font-normal text-muted-foreground">(you)</span> : null}
            </span>
            <span className="block truncate text-xs text-muted-foreground">{m.email ?? "Not moved to a partner account yet"}</span>
          </span>
        </span>
      ),
      sort: (m) => (m.displayName ?? m.email ?? "").toLowerCase(),
    },
    { key: "role", header: "Role", cell: (m) => <Badge tone={m.role === "OWNER" ? "info" : "muted"}>{m.role === "OWNER" ? <Crown className="size-3" /> : null}{humanize(m.role)}</Badge>, sort: (m) => ROLES.indexOf(m.role) },
    { key: "via", header: "Joined via", cell: (m) => <span className="text-muted-foreground">{humanize(m.joinedVia)}</span>, hideOnMobile: true },
    { key: "joined", header: "Joined", cell: (m) => <span className="text-muted-foreground">{formatRelative(m.createdAt)}</span>, sort: (m) => m.createdAt, align: "right", hideOnMobile: true },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", cell: (m) => <MemberMenu workspace={workspace} member={m} isMe={me?.id === m.id} viewer={me?.userId ?? null} owners={owners} /> },
  ];

  return (
    <Page>
      <PageHeader
        title="Team"
        description={`People who can work in ${workspace.displayName}.`}
        actions={
          c.can("MembersManage") ? (
            <Button variant="primary" onClick={() => url.set({ invite: "1" })}>
              <Plus /> Invite
            </Button>
          ) : null
        }
      />
      <Tabs
        value={tab}
        onChange={(v) => url.set({ tab: v })}
        tabs={[
          { value: "members", label: "Members", count: active.length },
          ...(c.can("MembersManage") ? [{ value: "invitations", label: "Invitations", count: pending.length }] : []),
          { value: "roles", label: "Roles" },
        ]}
      />
      {tab === "members" ? (
        <Card>
          {members.isLoading ? <TableSkeleton cols={4} /> : members.error ? <ErrorState error={members.error} onRetry={() => members.refetch()} /> : <DataTable caption="Members" columns={columns} rows={active} rowKey={(m) => m.id} sort={url.get("sort")} onSortChange={(s) => url.set({ sort: s })} empty={<EmptyState icon={Users} title="No members" />} />}
        </Card>
      ) : tab === "invitations" ? (
        <InvitationsTable workspace={workspace} query={invitations} onInvite={() => url.set({ invite: "1" })} />
      ) : (
        <Card>
          <ul className="divide-y divide-border">
            {ROLES.map((r) => (
              <li key={r} className="grid gap-1 px-4 py-3 sm:grid-cols-[140px_1fr]">
                <span className="text-[13px] font-medium">{humanize(r)}</span>
                <span className="text-[13px] text-muted-foreground">{ROLE_DESCRIPTIONS[r].replace(/developer configuration/g, "partner configuration")}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <InviteDialog workspace={workspace} open={url.get("invite") === "1"} onOpenChange={(o) => url.set({ invite: o ? "1" : null })} />
    </Page>
  );
}

function MemberMenu({ workspace, member, isMe, viewer, owners }: { workspace: Workspace; member: Member; isMe: boolean; viewer: string | null; owners: number }) {
  const toast = useToast();
  const router = useRouter();
  const c = useConsole();
  const allowed = memberActions(workspace, member, viewer, owners);
  const [dialog, setDialog] = React.useState<null | "role" | "remove" | "transfer" | "leave">(null);
  const [role, setRole] = React.useState<Role>(member.role);
  const path = { organizationId: workspace.id, memberId: member.id };
  const changeRole = useApiMutation<void>(() => ({ operation: "changeMemberRole", path, body: { role, expectedVersion: member.version } }), { invalidate: ["listMembers"] });
  const remove = useApiMutation<void>(() => ({ operation: "removeMember", path }), { invalidate: ["listMembers", "listOrganizations"] });
  const transfer = useApiMutation<void>(() => ({ operation: "transferOwnership", path: { organizationId: workspace.id }, body: { memberId: member.id } }), { invalidate: ["listMembers", "listOrganizations"] });
  if (!allowed.changeRole && !allowed.remove && !allowed.leave && !allowed.transferTo) return null;
  const who = member.displayName ?? member.email ?? "this member";
  return (
    <>
      <Menu>
        <MenuTrigger asChild>
          <Button size="iconSm" variant="ghost" aria-label={`Actions for ${who}`}>
            <MoreHorizontal />
          </Button>
        </MenuTrigger>
        <MenuContent>
          {allowed.changeRole ? <MenuItem onSelect={() => setDialog("role")}>Change role</MenuItem> : null}
          {allowed.transferTo ? (
            <MenuItem onSelect={() => setDialog("transfer")}>
              <Crown /> Make owner
            </MenuItem>
          ) : null}
          {allowed.remove || allowed.leave ? <MenuSeparator /> : null}
          {allowed.remove ? (
            <MenuItem danger onSelect={() => setDialog("remove")}>
              <UserMinus /> Remove
            </MenuItem>
          ) : null}
          {allowed.leave && isMe ? (
            <MenuItem danger onSelect={() => setDialog("leave")}>
              <LogOut /> Leave workspace
            </MenuItem>
          ) : null}
        </MenuContent>
      </Menu>
      <ConfirmDialog open={dialog === "role"} onOpenChange={(o) => !o && setDialog(null)} title={`Change ${who}'s role`} confirmLabel="Save" loading={changeRole.isPending} onConfirm={() => changeRole.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Role changed"), setDialog(null)) })}>
        <Field label="Role" htmlFor={`role-${member.id}`} hint={ROLE_DESCRIPTIONS[role]}>
          <Select id={`role-${member.id}`} value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {humanize(r)}
              </option>
            ))}
          </Select>
        </Field>
      </ConfirmDialog>
      <ConfirmDialog open={dialog === "remove"} onOpenChange={(o) => !o && setDialog(null)} title={`Remove ${who}?`} description="They lose access to this workspace immediately." danger confirmLabel="Remove" loading={remove.isPending} onConfirm={() => remove.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Member removed"), setDialog(null)) })} />
      <ConfirmDialog open={dialog === "transfer"} onOpenChange={(o) => !o && setDialog(null)} title={`Make ${who} an owner?`} description="Ownership transfers to them. You stay a member as admin." confirmLabel="Transfer ownership" danger loading={transfer.isPending} onConfirm={() => transfer.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Ownership transferred"), setDialog(null)) })} />
      <ConfirmDialog
        open={dialog === "leave"}
        onOpenChange={(o) => !o && setDialog(null)}
        title={`Leave ${workspace.displayName}?`}
        description="You lose access right away. Someone must invite you again to come back."
        danger
        confirmLabel="Leave"
        loading={remove.isPending}
        onConfirm={() =>
          remove.mutate(undefined, {
            onError: toast.error,
            onSuccess: () => {
              toast.ok("You left the workspace");
              setDialog(null);
              c.refresh();
              router.replace("/");
            },
          })
        }
      />
    </>
  );
}

function InvitationsTable({ workspace, query, onInvite }: { workspace: Workspace; query: ReturnType<typeof useApi<ListPage<Invitation>>>; onInvite: () => void }) {
  const toast = useToast();
  const resend = useApiMutation<string>((id) => ({ operation: "resendInvitation", path: { organizationId: workspace.id, invitationId: id } }), { invalidate: ["listInvitations"] });
  const revoke = useApiMutation<string>((id) => ({ operation: "revokeInvitation", path: { organizationId: workspace.id, invitationId: id } }), { invalidate: ["listInvitations"] });
  const rows = listOf(query.data).filter((i) => i.status === "PENDING");
  const columns: Column<Invitation>[] = [
    { key: "email", header: "Email", cell: (i) => <span className="font-medium">{i.email}</span>, sort: (i) => i.email },
    { key: "role", header: "Role", cell: (i) => humanize(i.role), sort: (i) => i.role },
    { key: "status", header: "Status", cell: (i) => <Badge tone={statusTone(i.status)}>{humanize(i.status)}</Badge> },
    { key: "expires", header: "Expires", cell: (i) => <span className="text-muted-foreground">{formatRelative(i.expiresAt)}</span>, sort: (i) => i.expiresAt, hideOnMobile: true },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      align: "right",
      cell: (i) => (
        <span className="inline-flex gap-1">
          <Button size="sm" variant="ghost" loading={resend.isPending && resend.variables === i.id} onClick={() => resend.mutate(i.id, { onError: toast.error, onSuccess: () => toast.ok("Invitation resent", i.email) })}>
            <RotateCw /> Resend
          </Button>
          <Button size="sm" variant="ghost" loading={revoke.isPending && revoke.variables === i.id} onClick={() => revoke.mutate(i.id, { onError: toast.error, onSuccess: () => toast.ok("Invitation revoked") })}>
            <XCircle /> Revoke
          </Button>
        </span>
      ),
    },
  ];
  return (
    <Card>
      {query.isLoading ? (
        <TableSkeleton cols={4} />
      ) : query.error ? (
        <ErrorState error={query.error} onRetry={() => query.refetch()} />
      ) : (
        <DataTable caption="Pending invitations" columns={columns} rows={rows} rowKey={(i) => i.id} empty={<EmptyState icon={Mail} title="No pending invitations" action={<Button onClick={onInvite}>Invite someone</Button>}>Invitations are emailed and expire after 7 days.</EmptyState>} />
      )}
    </Card>
  );
}

function InviteDialog({ workspace, open, onOpenChange }: { workspace: Workspace; open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [email, setEmail] = React.useState("");
  const [role, setRole] = React.useState<Role>("DEVELOPER");
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const [sent, setSent] = React.useState<InvitationWithToken | null>(null);
  const valid = /^[^@\s]+@[^@\s]+$/.test(email.trim());
  const invite = useApiMutation<void, InvitationWithToken>(() => ({ operation: "createInvitation", path: { organizationId: workspace.id }, body: { email: email.trim(), role }, idempotencyKey: key }), {
    invalidate: ["listInvitations"],
    onSuccess: (r) => setSent(r),
  });
  const close = (o: boolean) => {
    if (!o) {
      setSent(null);
      setEmail("");
      setKey(newIdempotencyKey());
    }
    onOpenChange(o);
  };
  const link = sent?.token ? `${PORTAL_ORIGIN}/invitations/accept#token=${sent.token}` : null;
  return (
    <Dialog
      open={open}
      onOpenChange={close}
      title={sent ? "Invitation sent" : "Invite a teammate"}
      footer={
        sent ? (
          <Button variant="primary" onClick={() => close(false)}>
            Done
          </Button>
        ) : (
          <>
            <Button onClick={() => close(false)}>Cancel</Button>
            <Button variant="primary" disabled={!valid} loading={invite.isPending} onClick={() => invite.mutate(undefined, { onError: toast.error })}>
              Send invitation
            </Button>
          </>
        )
      }
    >
      {sent ? (
        <div className="grid gap-3 text-[13px]">
          {sent.emailDelivery === "UNAVAILABLE" ? (
            <p className="rounded-md border border-warning/30 bg-warning/10 p-3">We couldn&apos;t email {sent.email} right now. Send them the link below yourself.</p>
          ) : (
            <p className="flex items-center gap-2">
              <Mail className="size-4 text-success" /> We emailed an invitation to <strong>{sent.email}</strong>.
            </p>
          )}
          {link ? (
            <>
              <p className="text-muted-foreground">You can also copy the link. It works once, for {sent.email} only, and is not shown again.</p>
              <CopyField value={link} label="invitation link" />
            </>
          ) : null}
        </div>
      ) : (
        <div className="grid gap-3">
          <Field label="Email" htmlFor="inv-email">
            <Input id="inv-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoFocus placeholder="teammate@company.com" />
          </Field>
          <Field label="Role" htmlFor="inv-role" hint={ROLE_DESCRIPTIONS[role]}>
            <Select id="inv-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {humanize(r)}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      )}
    </Dialog>
  );
}
