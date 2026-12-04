"use client";

import { Archive, FolderKanban, MoreHorizontal, Pause, Play, Plus, ShieldPlus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import * as React from "react";

import { Meter } from "@/components/ui/chart";
import { EmptyState, ErrorState, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog, Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@/components/ui/overlays";
import { Page, PageHeader, RequireEnvironment, Tabs } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, DefinitionList, Field, Input, Mono, Select, Skeleton } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { formatNumber, formatRelative, formatTimestamp, humanize, limitRatio, statusTone } from "@/lib/partner/presentation";
import type { Environment, EnvironmentLimits, Page as ListPage, Project, ProjectScopes, ScopeRegistry, Workspace } from "@/lib/partner/types";

export function ProjectsPage() {
  return <RequireEnvironment needs="workspace">{({ workspace }) => <ProjectsList workspace={workspace} />}</RequireEnvironment>;
}

function ProjectsList({ workspace }: { workspace: Workspace }) {
  const c = useConsole();
  const router = useRouter();
  const url = useUrlState();
  const q = useApi<ListPage<Project>>({ operation: "listProjects", path: { organizationId: workspace.id }, query: { limit: 100 } });
  const showArchived = url.get("archived") === "1";
  const rows = listOf(q.data).filter((p) => showArchived || p.status !== "ARCHIVED");
  const creating = url.get("create") === "1";

  const columns: Column<Project>[] = [
    {
      key: "name",
      header: "Name",
      cell: (p) => (
        <span className="flex items-center gap-2">
          <span className="font-medium">{p.displayName}</span>
          {c.project?.id === p.id ? <Badge tone="info">Selected</Badge> : null}
        </span>
      ),
      sort: (p) => p.displayName.toLowerCase(),
    },
    { key: "status", header: "Status", cell: (p) => <Badge tone={statusTone(p.status)} dot>{humanize(p.status)}</Badge>, sort: (p) => p.status },
    { key: "support", header: "Support email", cell: (p) => p.supportEmail ?? <span className="text-muted-foreground">—</span>, hideOnMobile: true },
    { key: "id", header: "ID", cell: (p) => <Mono className="text-muted-foreground">{p.id.slice(0, 8)}</Mono>, hideOnMobile: true },
    { key: "created", header: "Created", cell: (p) => <span className="text-muted-foreground">{formatRelative(p.createdAt)}</span>, sort: (p) => p.createdAt, align: "right" },
  ];

  return (
    <Page>
      <PageHeader
        title="Projects"
        description="A project is one integration: its Sandbox and Production environments, keys, webhooks and go-live."
        actions={
          c.can("ProjectsManage") ? (
            <Button variant="primary" onClick={() => url.set({ create: "1" })}>
              <Plus /> New project
            </Button>
          ) : null
        }
      />
      <Card>
        <div className="flex items-center justify-end border-b border-border px-3 py-2">
          <label className="text-[13px] text-muted-foreground">
            <input type="checkbox" className="mr-1.5 align-middle" checked={showArchived} onChange={(e) => url.set({ archived: e.target.checked ? "1" : null })} />
            Show archived
          </label>
        </div>
        {q.isLoading ? (
          <TableSkeleton cols={5} />
        ) : q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : (
          <DataTable
            caption="Projects"
            columns={columns}
            rows={rows}
            rowKey={(p) => p.id}
            sort={url.get("sort")}
            onSortChange={(s) => url.set({ sort: s })}
            onRowClick={(p) => router.push(`/projects/${p.id}`)}
            empty={
              <EmptyState icon={FolderKanban} title="No projects yet" action={c.can("ProjectsManage") ? <Button variant="primary" onClick={() => url.set({ create: "1" })}>New project</Button> : undefined}>
                Create a project for each product or integration you build.
              </EmptyState>
            }
          />
        )}
      </Card>
      <CreateProjectDialog workspace={workspace} open={creating} onOpenChange={(o) => url.set({ create: o ? "1" : null })} />
    </Page>
  );
}

function CreateProjectDialog({ workspace, open, onOpenChange }: { workspace: Workspace; open: boolean; onOpenChange: (o: boolean) => void }) {
  const c = useConsole();
  const toast = useToast();
  const router = useRouter();
  const [name, setName] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const create = useApiMutation<void, Project>(
    () => ({ operation: "createProject", path: { organizationId: workspace.id }, body: { displayName: name.trim(), ...(email.trim() ? { supportEmail: email.trim() } : {}) }, idempotencyKey: key }),
    {
      invalidate: ["listProjects"],
      onSuccess: (p) => {
        toast.ok("Project created", p.displayName);
        c.setProject(p.id);
        setName("");
        setEmail("");
        setKey(newIdempotencyKey());
        onOpenChange(false);
        router.push(`/projects/${p.id}`);
      },
    },
  );
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="New project"
      size="sm"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" type="submit" form="create-project" loading={create.isPending} disabled={!name.trim()}>
            Create project
          </Button>
        </>
      }
    >
      <form
        id="create-project"
        className="grid gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate(undefined, { onError: toast.error });
        }}
      >
        <Field label="Name" htmlFor="p-name">
          <Input id="p-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} autoFocus placeholder="Telehealth app" />
        </Field>
        <Field label="Support email (optional)" htmlFor="p-email" hint="Shown to CF Meet support for incidents about this project.">
          <Input id="p-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={254} />
        </Field>
      </form>
    </Dialog>
  );
}

// ----------------------------------------------------------------------------- detail

export function ProjectDetailPage({ projectId }: { projectId: string }) {
  const c = useConsole();
  const toast = useToast();
  const url = useUrlState();
  const tab = url.get("tab") ?? "environments";
  const q = useApi<Project>({ operation: "getProject", path: { projectId } });
  const [confirm, setConfirm] = React.useState<null | "suspend" | "resume" | "archive">(null);
  const [renaming, setRenaming] = React.useState(false);
  const action = useApiMutation<"suspend" | "resume" | "archive">(
    (kind) => ({ operation: kind === "suspend" ? "suspendProject" : kind === "resume" ? "resumeProject" : "archiveProject", path: { projectId } }),
    { invalidate: ["getProject", "listProjects"] },
  );
  const p = q.data;
  const manage = c.can("ProjectsManage");

  if (q.isLoading) {
    return (
      <Page>
        <Skeleton className="mb-4 h-7 w-56" />
        <Skeleton className="h-72" />
      </Page>
    );
  }
  if (q.error || !p) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;

  return (
    <Page>
      <div className="mb-1 text-[13px] text-muted-foreground">
        <Link href="/projects" className="hover:text-foreground">
          Projects
        </Link>{" "}
        /
      </div>
      <PageHeader
        title={p.displayName}
        meta={<Badge tone={statusTone(p.status)} dot>{humanize(p.status)}</Badge>}
        description={<>ID <Mono>{p.id}</Mono> · created {formatTimestamp(p.createdAt)}</>}
        actions={
          <>
            {c.project?.id !== p.id ? (
              <Button onClick={() => c.setProject(p.id)}>Use this project</Button>
            ) : (
              <Badge tone="info">Selected in top bar</Badge>
            )}
            {manage && p.status !== "ARCHIVED" ? (
              <Menu>
                <MenuTrigger asChild>
                  <Button size="icon" aria-label="Project actions">
                    <MoreHorizontal />
                  </Button>
                </MenuTrigger>
                <MenuContent>
                  <MenuItem onSelect={() => setRenaming(true)}>Rename / support email</MenuItem>
                  {p.status === "ACTIVE" ? (
                    <MenuItem onSelect={() => setConfirm("suspend")}>
                      <Pause /> Suspend
                    </MenuItem>
                  ) : (
                    <MenuItem onSelect={() => setConfirm("resume")}>
                      <Play /> Resume
                    </MenuItem>
                  )}
                  <MenuSeparator />
                  <MenuItem danger onSelect={() => setConfirm("archive")}>
                    <Archive /> Archive
                  </MenuItem>
                </MenuContent>
              </Menu>
            ) : null}
          </>
        }
      />
      <Tabs
        value={tab}
        onChange={(v) => url.set({ tab: v })}
        tabs={[
          { value: "environments", label: "Environments" },
          { value: "scopes", label: "Scopes" },
          { value: "limits", label: "Limits" },
        ]}
      />
      {tab === "environments" ? <EnvironmentsTab project={p} /> : tab === "scopes" ? <ScopesTab project={p} /> : <LimitsTab project={p} />}
      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={confirm === "archive" ? "Archive project?" : confirm === "suspend" ? "Suspend project?" : "Resume project?"}
        description={
          confirm === "archive"
            ? "Archiving is permanent: every key stops working and the project becomes read-only."
            : confirm === "suspend"
              ? "All API keys of this project stop authenticating until you resume it."
              : "Keys of this project authenticate again."
        }
        danger={confirm !== "resume"}
        confirmLabel={confirm === "archive" ? "Archive" : confirm === "suspend" ? "Suspend" : "Resume"}
        loading={action.isPending}
        onConfirm={() =>
          confirm &&
          action.mutate(confirm, {
            onError: toast.error,
            onSuccess: () => {
              toast.ok(`Project ${confirm === "archive" ? "archived" : confirm === "suspend" ? "suspended" : "resumed"}`);
              setConfirm(null);
            },
          })
        }
      />
      <RenameProjectDialog project={p} open={renaming} onOpenChange={setRenaming} />
    </Page>
  );
}

function RenameProjectDialog({ project, open, onOpenChange }: { project: Project; open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [name, setName] = React.useState(project.displayName);
  const [email, setEmail] = React.useState(project.supportEmail ?? "");
  const save = useApiMutation<void>(
    () => ({ operation: "updateProject", path: { projectId: project.id }, body: { expectedVersion: project.version, displayName: name.trim(), supportEmail: email.trim() || null } }),
    { invalidate: ["getProject", "listProjects"], onSuccess: () => (toast.ok("Project saved"), onOpenChange(false)) },
  );
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Edit project"
      size="sm"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" loading={save.isPending} disabled={!name.trim()} onClick={() => save.mutate(undefined, { onError: toast.error })}>
            Save
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        <Field label="Name" htmlFor="rp-name">
          <Input id="rp-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
        </Field>
        <Field label="Support email" htmlFor="rp-email">
          <Input id="rp-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
      </div>
    </Dialog>
  );
}

function EnvironmentsTab({ project }: { project: Project }) {
  const c = useConsole();
  const toast = useToast();
  const q = useApi<ListPage<Environment>>({ operation: "listEnvironments", path: { projectId: project.id }, query: { limit: 100 } });
  const [adding, setAdding] = React.useState(false);
  const [kind, setKind] = React.useState<"SANDBOX" | "TEST">("TEST");
  const [name, setName] = React.useState("");
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const create = useApiMutation<void, Environment>(
    () => ({ operation: "createEnvironment", path: { projectId: project.id }, body: { kind, ...(name.trim() ? { displayName: name.trim() } : {}) }, idempotencyKey: key }),
    { invalidate: ["listEnvironments"], onSuccess: () => (toast.ok("Environment created"), setAdding(false), setName(""), setKey(newIdempotencyKey())) },
  );
  const toggle = useApiMutation<Environment>((e) => ({ operation: e.status === "ACTIVE" ? "suspendEnvironment" : "resumeEnvironment", path: { environmentId: e.id } }), { invalidate: ["listEnvironments"] });
  const columns: Column<Environment>[] = [
    { key: "name", header: "Environment", cell: (e) => <span className="font-medium">{e.displayName}</span>, sort: (e) => e.displayName },
    { key: "kind", header: "Kind", cell: (e) => <Badge tone={e.kind === "PRODUCTION" ? "ok" : "warn"}>{humanize(e.kind)}</Badge>, sort: (e) => e.kind },
    { key: "status", header: "Status", cell: (e) => <Badge tone={statusTone(e.status)} dot>{humanize(e.status)}</Badge> },
    { key: "access", header: "Production access", cell: (e) => <span className="text-muted-foreground">{humanize(e.productionAccessState)}</span>, hideOnMobile: true },
    { key: "id", header: "ID", cell: (e) => <Mono className="text-muted-foreground">{e.id}</Mono>, hideOnMobile: true },
    {
      key: "actions",
      header: "",
      align: "right",
      cell: (e) =>
        c.can("EnvironmentsManage") && e.kind !== "PRODUCTION" ? (
          <Button size="sm" variant="ghost" onClick={(ev) => (ev.stopPropagation(), toggle.mutate(e, { onError: toast.error }))}>
            {e.status === "ACTIVE" ? "Suspend" : "Resume"}
          </Button>
        ) : null,
    },
  ];
  return (
    <Card>
      <CardHeader
        title="Environments"
        description="Sandbox and Test are self-service. Production is created by CF Meet when go-live is approved."
        actions={
          c.can("EnvironmentsManage") ? (
            <Button size="sm" onClick={() => setAdding(true)}>
              <Plus /> Add environment
            </Button>
          ) : null
        }
      />
      {q.isLoading ? <TableSkeleton cols={5} rows={3} /> : q.error ? <ErrorState error={q.error} onRetry={() => q.refetch()} /> : <DataTable caption="Environments" columns={columns} rows={listOf(q.data)} rowKey={(e) => e.id} empty={<EmptyState title="No environments">Add a Sandbox environment to start.</EmptyState>} />}
      <Dialog
        open={adding}
        onOpenChange={setAdding}
        title="Add environment"
        size="sm"
        footer={
          <>
            <Button onClick={() => setAdding(false)}>Cancel</Button>
            <Button variant="primary" loading={create.isPending} onClick={() => create.mutate(undefined, { onError: toast.error })}>
              Add
            </Button>
          </>
        }
      >
        <div className="grid gap-3">
          <Field label="Kind" htmlFor="env-kind">
            <Select id="env-kind" value={kind} onChange={(e) => setKind(e.target.value as "SANDBOX" | "TEST")}>
              <option value="SANDBOX">Sandbox</option>
              <option value="TEST">Test</option>
            </Select>
          </Field>
          <Field label="Name (optional)" htmlFor="env-name">
            <Input id="env-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="Staging" />
          </Field>
        </div>
      </Dialog>
    </Card>
  );
}

function scopeName(s: Record<string, unknown>): string {
  return String(s.scope ?? s.name ?? s.id ?? "");
}

function ScopesTab({ project }: { project: Project }) {
  const c = useConsole();
  const toast = useToast();
  const granted = useApi<ProjectScopes>({ operation: "listProjectScopes", path: { projectId: project.id } });
  const registry = useApi<ScopeRegistry>({ operation: "listScopeRegistry" });
  const [pick, setPick] = React.useState("");
  const grant = useApiMutation<string>((scope) => ({ operation: "grantProjectScope", path: { projectId: project.id }, body: { scope } }), { invalidate: ["listProjectScopes"] });
  const withdraw = useApiMutation<string>((scope) => ({ operation: "withdrawProjectScope", path: { projectId: project.id, scope } }), { invalidate: ["listProjectScopes"] });
  const names = new Set((granted.data?.scopes ?? []).map(scopeName));
  const grantable = (registry.data?.items ?? []).filter((s) => s.selfServiceGrantable && !names.has(s.name));
  const describe = new Map((registry.data?.items ?? []).map((s) => [s.name, s]));
  return (
    <Card>
      <CardHeader title="Scopes" description="What this project's keys may call. Regulated scopes need go-live approval." />
      {c.can("ProjectsManage") && grantable.length ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-3">
          <Select aria-label="Scope to grant" className="w-72" value={pick} onChange={(e) => setPick(e.target.value)}>
            <option value="">Choose a scope…</option>
            {grantable.map((s) => (
              <option key={s.name} value={s.name}>
                {s.name}
              </option>
            ))}
          </Select>
          <Button size="sm" disabled={!pick} loading={grant.isPending} onClick={() => grant.mutate(pick, { onError: toast.error, onSuccess: () => (toast.ok("Scope granted", pick), setPick("")) })}>
            <ShieldPlus /> Grant
          </Button>
        </div>
      ) : null}
      {granted.isLoading ? (
        <TableSkeleton rows={3} cols={3} />
      ) : granted.error ? (
        <ErrorState error={granted.error} onRetry={() => granted.refetch()} />
      ) : names.size === 0 ? (
        <EmptyState title="No scopes granted">Grant the scopes your integration needs, for example meetings or messaging.</EmptyState>
      ) : (
        <ul className="divide-y divide-border">
          {[...names].sort().map((n) => (
            <li key={n} className="flex items-center gap-3 px-4 py-2.5">
              <Mono className="font-medium">{n}</Mono>
              <span className="flex-1 truncate text-xs text-muted-foreground">{describe.get(n)?.description ?? ""}</span>
              {describe.get(n)?.regulated ? <Badge tone="warn">Regulated</Badge> : null}
              {c.can("ProjectsManage") ? (
                <Button size="iconSm" variant="ghost" aria-label={`Withdraw ${n}`} onClick={() => withdraw.mutate(n, { onError: toast.error, onSuccess: () => toast.ok("Scope withdrawn", n) })}>
                  <Trash2 />
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function LimitsTable({ environment }: { environment: Environment }) {
  const q = useApi<EnvironmentLimits>({ operation: "getEnvironmentLimits", path: { environmentId: environment.id } }, { poll: 30_000 });
  if (q.isLoading) return <TableSkeleton rows={3} cols={4} />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const limits = q.data?.limits ?? [];
  if (!limits.length) return <EmptyState title="No limits reported">This environment has no metered limits yet.</EmptyState>;
  return (
    <ul className="divide-y divide-border">
      {limits.map((l) => {
        const ratio = limitRatio(l.current, l.ceiling);
        return (
          <li key={`${l.limit}-${l.window}`} className="grid gap-1.5 px-4 py-3 sm:grid-cols-[1fr_200px_160px] sm:items-center sm:gap-4">
            <div>
              <p className="text-[13px] font-medium">{humanize(l.limit)}</p>
              <p className="text-xs text-muted-foreground">
                Per {l.window.toLowerCase()} · set by {humanize(l.limitingLevel ?? l.enforcedBy)}
              </p>
            </div>
            <Meter ratio={ratio} label={`${humanize(l.limit)} used`} />
            <p className="text-right text-[13px] tabular">
              {formatNumber(l.current)} <span className="text-muted-foreground">/ {formatNumber(l.ceiling)}</span>
            </p>
          </li>
        );
      })}
    </ul>
  );
}

function LimitsTab({ project }: { project: Project }) {
  const q = useApi<ListPage<Environment>>({ operation: "listEnvironments", path: { projectId: project.id }, query: { limit: 100 } });
  const envs = listOf(q.data);
  const [envId, setEnvId] = React.useState<string | null>(null);
  const env = envs.find((e) => e.id === envId) ?? envs[0] ?? null;
  return (
    <Card>
      <CardHeader
        title="Limits"
        description="Effective rate and capacity limits, and how close you are"
        actions={
          envs.length > 1 ? (
            <Select aria-label="Environment" className="w-44" value={env?.id ?? ""} onChange={(e) => setEnvId(e.target.value)}>
              {envs.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.displayName}
                </option>
              ))}
            </Select>
          ) : null
        }
      />
      {env ? <LimitsTable environment={env} /> : q.isLoading ? <TableSkeleton rows={2} cols={3} /> : <EmptyState title="No environments" />}
      {env ? (
        <div className="border-t border-border px-4 py-3">
          <DefinitionList items={[["Environment ID", <Mono key="e">{env.id}</Mono>]]} />
        </div>
      ) : null}
    </Card>
  );
}
