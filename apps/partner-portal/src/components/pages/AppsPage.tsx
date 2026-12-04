"use client";

import { AppWindow, KeyRound, Send } from "lucide-react";
import * as React from "react";

import { CopyField, EmptyState, ErrorState, SecretOnceDialog, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog } from "@/components/ui/overlays";
import { Page, PageHeader, RequireEnvironment, Tabs } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Checkbox, DefinitionList, Field, Input, Mono, Select, Skeleton, Textarea } from "@/components/ui/primitives";
import { DataTable, type Column } from "@/components/ui/table";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey, PartnerApiError } from "@/lib/partner/client";
import { formatRelative, formatTimestamp, humanize, oneTimeSecret, statusTone, type OneTimeSecret } from "@/lib/partner/presentation";
import { APP_BOT_SCOPES, APP_EVENT_TYPES, APP_USER_SCOPES, type App, type AppClientSecret, type AppGrant, type AppManifest, type Page as ListPage, type Project } from "@/lib/partner/types";

export function AppsPage() {
  return <RequireEnvironment needs="project">{({ project }) => <Apps project={project} />}</RequireEnvironment>;
}

function Apps({ project }: { project: Project }) {
  const c = useConsole();
  const url = useUrlState();
  const q = useApi<App>({ operation: "getProjectApp", path: { projectId: project.id } });
  const missing = q.error instanceof PartnerApiError && q.error.status === 404;
  const tab = url.get("tab") ?? "manifest";
  const [secret, setSecret] = React.useState<OneTimeSecret | null>(null);
  const manage = c.can("AppsManage");

  if (!c.can("AppsRead")) {
    return (
      <Page>
        <PageHeader title="Apps" />
        <Card>
          <EmptyState icon={AppWindow} title="Owners and admins manage apps">Ask a workspace owner for access.</EmptyState>
        </Card>
      </Page>
    );
  }

  return (
    <Page>
      <PageHeader
        title="Apps"
        description={<>Register <strong>{project.displayName}</strong> as a CF Meet app: users and workspaces install it with OAuth, and it can add bots and in-meeting surfaces.</>}
        meta={q.data ? <Badge tone={statusTone(q.data.status)} dot>{humanize(q.data.status)}</Badge> : null}
      />
      {q.isLoading ? (
        <Skeleton className="h-80" />
      ) : missing ? (
        <Card>
          <CardHeader title="Register an app" description="Describe your app. You can change everything until you submit it for review." />
          <div className="p-4">{manage ? <ManifestForm project={project} app={null} /> : <p className="text-[13px] text-muted-foreground">No app registered for this project.</p>}</div>
        </Card>
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.data ? (
        <>
          <AppSummary app={q.data} manage={manage} onSecret={setSecret} />
          <Tabs
            value={tab}
            onChange={(v) => url.set({ tab: v })}
            tabs={[
              { value: "manifest", label: "Manifest" },
              { value: "grants", label: "Installs" },
              { value: "test", label: "Test accounts", count: q.data.testAccountIds.length },
            ]}
          />
          {tab === "manifest" ? (
            <Card>
              <div className="p-4">{manage ? <ManifestForm project={project} app={q.data} /> : <pre className="overflow-auto text-xs">{JSON.stringify(q.data.manifest, null, 2)}</pre>}</div>
            </Card>
          ) : tab === "grants" ? (
            <Grants project={project} />
          ) : (
            <TestAccounts project={project} app={q.data} manage={manage} />
          )}
        </>
      ) : null}
      <SecretOnceDialog open={Boolean(secret)} onClose={() => setSecret(null)} title="Client secret" secret={secret} label="client secret">
        <p className="text-xs text-muted-foreground">Use it only on your server for the OAuth token exchange.</p>
      </SecretOnceDialog>
    </Page>
  );
}

function AppSummary({ app, manage, onSecret }: { app: App; manage: boolean; onSecret: (s: OneTimeSecret) => void }) {
  const toast = useToast();
  const [confirm, setConfirm] = React.useState<null | "secret" | "submit">(null);
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const rotate = useApiMutation<void, AppClientSecret>(() => ({ operation: "rotateProjectAppSecret", path: { projectId: app.projectId }, idempotencyKey: key }), { invalidate: ["getProjectApp"] });
  const submit = useApiMutation<void, App>(() => ({ operation: "submitProjectApp", path: { projectId: app.projectId } }), { invalidate: ["getProjectApp"] });
  const canSubmit = app.status === "DRAFT" || app.status === "REJECTED" || (app.pendingChanges && app.status !== "SUBMITTED" && app.status !== "IN_REVIEW");
  return (
    <Card className="mb-4">
      <div className="grid gap-4 p-4 md:grid-cols-[1fr_auto]">
        <DefinitionList
          items={[
            ["Client ID", <CopyField key="c" value={app.clientId} label="client ID" className="max-w-sm" />],
            ["Client secret", app.secretIssuedAt ? `Issued ${formatRelative(app.secretIssuedAt)}` : "Not issued yet"],
            ["Version", `v${app.currentVersion}${app.liveVersion !== app.currentVersion ? ` (live v${app.liveVersion})` : ""}${app.pendingChanges ? " · unpublished changes" : ""}`],
            ["Review", app.review ? `${humanize(app.review.reasonCode ?? "decided")} · ${formatTimestamp(app.review.decidedAt)}` : app.submittedVersion ? `v${app.submittedVersion} submitted` : "Not submitted"],
            ["Directory", app.listedInDirectory ? "Listed in the CF Meet app directory" : "Not listed"],
          ]}
        />
        {manage ? (
          <div className="flex flex-wrap items-start gap-2 md:flex-col">
            <Button onClick={() => setConfirm("secret")}>
              <KeyRound /> {app.secretIssuedAt ? "Rotate client secret" : "Create client secret"}
            </Button>
            <Button variant="primary" disabled={!canSubmit} onClick={() => setConfirm("submit")}>
              <Send /> Submit for review
            </Button>
          </div>
        ) : null}
      </div>
      <ConfirmDialog
        open={confirm === "secret"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={app.secretIssuedAt ? "Rotate client secret?" : "Create client secret?"}
        description={app.secretIssuedAt ? "The current secret stops working. Update your server right after." : "The secret is shown once."}
        confirmLabel={app.secretIssuedAt ? "Rotate" : "Create"}
        loading={rotate.isPending}
        onConfirm={() => rotate.mutate(undefined, { onError: toast.error, onSuccess: (r) => (setConfirm(null), setKey(newIdempotencyKey()), onSecret(oneTimeSecret(r.clientSecret))) })}
      />
      <ConfirmDialog
        open={confirm === "submit"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Submit for review?"
        description="CF Meet reviews this version of your manifest. You'll get a notification with the decision."
        confirmLabel="Submit"
        loading={submit.isPending}
        onConfirm={() => submit.mutate(undefined, { onError: toast.error, onSuccess: () => (setConfirm(null), toast.ok("Submitted for review")) })}
      />
    </Card>
  );
}

const httpsOrEmpty = (v: string) => !v || /^https:\/\/\S+$/.test(v);

function ManifestForm({ project, app }: { project: Project; app: App | null }) {
  const toast = useToast();
  const m: Partial<AppManifest> = app?.manifest ?? {};
  const [name, setName] = React.useState(m.name ?? project.displayName);
  const [logoUrl, setLogoUrl] = React.useState(m.logoUrl ?? "");
  const [privacyUrl, setPrivacyUrl] = React.useState(m.privacyUrl ?? "");
  const [termsUrl, setTermsUrl] = React.useState(m.termsUrl ?? "");
  const [redirects, setRedirects] = React.useState((m.redirectUris ?? []).join("\n"));
  const [userScopes, setUserScopes] = React.useState<string[]>(m.userScopes ?? []);
  const [botScopes, setBotScopes] = React.useState<string[]>(m.botScopes ?? []);
  const [events, setEvents] = React.useState<string[]>(m.eventTypes ?? []);
  const [surface, setSurface] = React.useState(m.meetingSurface?.url ?? "");
  const [distribution, setDistribution] = React.useState<"PRIVATE" | "PUBLIC">(m.distribution ?? "PRIVATE");
  const uris = redirects.split(/\s+/).map((s) => s.trim()).filter(Boolean);
  const badUri = uris.find((u) => !/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(\/|$))[^#*]*$/.test(u));
  const urlErrors = { logo: !httpsOrEmpty(logoUrl), privacy: !httpsOrEmpty(privacyUrl), terms: !httpsOrEmpty(termsUrl), surface: !httpsOrEmpty(surface) };
  const valid = name.trim() && uris.length > 0 && uris.length <= 10 && !badUri && !Object.values(urlErrors).some(Boolean);
  const save = useApiMutation<void, App>(
    () => ({
      operation: "putProjectApp",
      path: { projectId: project.id },
      body: {
        name: name.trim(),
        logoUrl: logoUrl || null,
        privacyUrl: privacyUrl || null,
        termsUrl: termsUrl || null,
        redirectUris: [...new Set(uris)],
        userScopes,
        botScopes,
        eventTypes: events,
        meetingSurface: surface ? { url: surface } : null,
        distribution,
      },
    }),
    { invalidate: ["getProjectApp"], onSuccess: () => toast.ok(app ? "Manifest saved" : "App registered") },
  );
  const toggle = (list: string[], set: (v: string[]) => void, v: string, on: boolean) => set(on ? [...new Set([...list, v])] : list.filter((x) => x !== v));

  return (
    <form
      className="grid gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (valid) save.mutate(undefined, { onError: toast.error });
      }}
    >
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="App name" htmlFor="app-name">
          <Input id="app-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} />
        </Field>
        <Field label="Distribution" htmlFor="app-dist" hint="Private: only your workspaces. Public: listed after review.">
          <Select id="app-dist" value={distribution} onChange={(e) => setDistribution(e.target.value as "PRIVATE" | "PUBLIC")}>
            <option value="PRIVATE">Private</option>
            <option value="PUBLIC">Public</option>
          </Select>
        </Field>
        <Field label="Logo URL" htmlFor="app-logo" error={urlErrors.logo ? "https:// only" : null}>
          <Input id="app-logo" value={logoUrl} onChange={(e) => setLogoUrl(e.target.value)} placeholder="https://" />
        </Field>
        <Field label="Meeting surface URL (optional)" htmlFor="app-surface" error={urlErrors.surface ? "https:// only" : null} hint="Loaded inside a meeting side panel.">
          <Input id="app-surface" value={surface} onChange={(e) => setSurface(e.target.value)} placeholder="https://" />
        </Field>
        <Field label="Privacy policy URL" htmlFor="app-privacy" error={urlErrors.privacy ? "https:// only" : null}>
          <Input id="app-privacy" value={privacyUrl} onChange={(e) => setPrivacyUrl(e.target.value)} placeholder="https://" />
        </Field>
        <Field label="Terms URL" htmlFor="app-terms" error={urlErrors.terms ? "https:// only" : null}>
          <Input id="app-terms" value={termsUrl} onChange={(e) => setTermsUrl(e.target.value)} placeholder="https://" />
        </Field>
      </div>
      <Field label="Redirect URIs (one per line, up to 10)" htmlFor="app-redirects" error={badUri ? `Not allowed: ${badUri}` : uris.length > 10 ? "At most 10." : null} hint="https, or http on localhost for development. No wildcards or fragments.">
        <Textarea id="app-redirects" value={redirects} onChange={(e) => setRedirects(e.target.value)} className="font-mono text-[12px]" rows={3} />
      </Field>
      <div className="grid gap-4 md:grid-cols-3">
        <CheckGroup label="User scopes" options={APP_USER_SCOPES} value={userScopes} onToggle={(v, on) => toggle(userScopes, setUserScopes, v, on)} />
        <CheckGroup label="Bot scopes" options={APP_BOT_SCOPES} value={botScopes} onToggle={(v, on) => toggle(botScopes, setBotScopes, v, on)} />
        <CheckGroup label="Events" options={APP_EVENT_TYPES} value={events} onToggle={(v, on) => toggle(events, setEvents, v, on)} scroll />
      </div>
      <div className="flex justify-end">
        <Button variant="primary" type="submit" loading={save.isPending} disabled={!valid}>
          {app ? "Save manifest" : "Register app"}
        </Button>
      </div>
    </form>
  );
}

function CheckGroup({ label, options, value, onToggle, scroll }: { label: string; options: readonly string[]; value: string[]; onToggle: (v: string, on: boolean) => void; scroll?: boolean }) {
  return (
    <fieldset className="grid gap-1.5">
      <legend className="mb-1 text-xs font-medium">{label}</legend>
      <div className={scroll ? "grid max-h-48 gap-1.5 overflow-y-auto rounded-md border border-border p-2" : "grid gap-1.5"}>
        {options.map((o) => (
          <label key={o} className="flex items-center gap-2 text-[12px]">
            <Checkbox checked={value.includes(o)} onCheckedChange={(v) => onToggle(o, v === true)} />
            <Mono>{o}</Mono>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function Grants({ project }: { project: Project }) {
  const q = useApi<ListPage<AppGrant>>({ operation: "listProjectAppGrants", path: { projectId: project.id } });
  const columns: Column<AppGrant>[] = [
    { key: "target", header: "Installed for", cell: (g) => humanize(g.target), sort: (g) => g.target ?? "" },
    { key: "scopes", header: "Scopes", cell: (g) => <span className="flex flex-wrap gap-1">{g.scopes.map((s) => <Badge key={s}>{s}</Badge>)}</span> },
    { key: "status", header: "Status", cell: (g) => <Badge tone={statusTone(g.status)}>{humanize(g.status)}</Badge> },
    { key: "created", header: "Installed", cell: (g) => <span className="text-muted-foreground">{formatRelative(g.createdAt)}</span>, sort: (g) => g.createdAt ?? "", align: "right" },
  ];
  return (
    <Card>
      {q.isLoading ? <TableSkeleton cols={4} /> : q.error ? <ErrorState error={q.error} onRetry={() => q.refetch()} /> : <DataTable caption="App installs" columns={columns} rows={listOf(q.data)} rowKey={(g) => g.id} empty={<EmptyState icon={AppWindow} title="No installs yet">Users and workspaces that install your app appear here.</EmptyState>} />}
    </Card>
  );
}

function TestAccounts({ project, app, manage }: { project: Project; app: App; manage: boolean }) {
  const toast = useToast();
  const [text, setText] = React.useState(app.testAccountIds.join("\n"));
  const ids = text.split(/\s+/).map((s) => s.trim()).filter(Boolean);
  const bad = ids.find((id) => !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id));
  const save = useApiMutation<void>(() => ({ operation: "putProjectAppTestAccounts", path: { projectId: project.id }, body: { accountIds: [...new Set(ids)] } }), { invalidate: ["getProjectApp"], onSuccess: () => toast.ok("Test accounts saved") });
  return (
    <Card>
      <CardHeader title="Test accounts" description="CF Meet account IDs that may install the app before it is approved (up to 25)." />
      <div className="grid gap-3 p-4">
        <Field label="Account IDs (one per line)" htmlFor="test-ids" error={bad ? `Not a UUID: ${bad}` : ids.length > 25 ? "At most 25." : null}>
          <Textarea id="test-ids" value={text} onChange={(e) => setText(e.target.value)} className="font-mono text-[12px]" rows={5} disabled={!manage} />
        </Field>
        {manage ? (
          <Button variant="primary" className="w-fit" disabled={Boolean(bad) || ids.length > 25} loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>
            Save test accounts
          </Button>
        ) : null}
      </div>
    </Card>
  );
}
