"use client";

import { Globe, Plus, ShieldCheck, Smartphone, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import * as React from "react";

import { CopyField, EmptyState, ErrorState, TableSkeleton, useToast } from "@/components/ui/feedback";
import { ConfirmDialog, Dialog } from "@/components/ui/overlays";
import { EnvBadge, Page, PageHeader, RequireEnvironment, Tabs } from "@/components/ui/page";
import { Badge, Button, Card, CardHeader, Checkbox, DefinitionList, Field, Input, Mono, Select, Skeleton, Switch, Textarea } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation, useUrlState } from "@/lib/hooks";
import { listOf, newIdempotencyKey, PartnerApiError } from "@/lib/partner/client";
import { formatTimestamp, humanize, statusTone } from "@/lib/partner/presentation";
import type { AlertRule, AlertRuleKind, AllowedOrigins, CredentialPolicy, DataPage, Environment, Member, OrganizationSso, Page as ListPage, PushCredential, SecurityPolicy, SsoDomain, SupportProfile, Workspace } from "@/lib/partner/types";

const TABS = [
  { value: "workspace", label: "Workspace" },
  { value: "keys", label: "Key policy" },
  { value: "support", label: "Support contacts" },
  { value: "alerts", label: "Alert rules" },
  { value: "sso", label: "SSO & domains" },
  { value: "security", label: "Security policy" },
  { value: "websites", label: "Allowed websites" },
  { value: "push", label: "Push keys" },
];

export function SettingsPage() {
  const url = useUrlState();
  const tab = url.get("tab") ?? "workspace";
  return (
    <RequireEnvironment needs="workspace">
      {({ workspace }) => (
        <Page>
          <PageHeader title="Settings" description={workspace.displayName} />
          <Tabs tabs={TABS} value={tab} onChange={(v) => url.set({ tab: v })} />
          {tab === "workspace" ? <WorkspaceTab workspace={workspace} /> : null}
          {tab === "keys" ? <KeyPolicyTab workspace={workspace} /> : null}
          {tab === "support" ? <SupportTab workspace={workspace} /> : null}
          {tab === "alerts" ? <AlertsTab workspace={workspace} /> : null}
          {tab === "sso" ? <SsoTab workspace={workspace} /> : null}
          {tab === "security" ? <SecurityTab workspace={workspace} /> : null}
          {tab === "websites" ? <EnvScoped>{(env) => <WebsitesTab environment={env} />}</EnvScoped> : null}
          {tab === "push" ? <EnvScoped>{(env) => <PushTab environment={env} />}</EnvScoped> : null}
        </Page>
      )}
    </RequireEnvironment>
  );
}

function EnvScoped({ children }: { children: (env: Environment) => React.ReactNode }) {
  const c = useConsole();
  if (!c.environment) return <Card><EmptyState title="Select a project with a Sandbox environment">These settings are per environment.</EmptyState></Card>;
  return <>{children(c.environment)}</>;
}

function Section({ title, description, children, footer }: { title: string; description?: React.ReactNode; children: React.ReactNode; footer?: React.ReactNode }) {
  return (
    <Card className="mb-4">
      <CardHeader title={title} description={description} />
      <div className="p-4">{children}</div>
      {footer ? <div className="flex justify-end gap-2 border-t border-border px-4 py-3">{footer}</div> : null}
    </Card>
  );
}

function WorkspaceTab({ workspace }: { workspace: Workspace }) {
  const c = useConsole();
  const toast = useToast();
  const router = useRouter();
  const [name, setName] = React.useState(workspace.displayName);
  const [email, setEmail] = React.useState(workspace.supportEmail ?? "");
  const [closing, setClosing] = React.useState(false);
  const [confirmName, setConfirmName] = React.useState("");
  const save = useApiMutation<void>(() => ({ operation: "updateOrganization", path: { organizationId: workspace.id }, body: { expectedVersion: workspace.version, displayName: name.trim(), supportEmail: email.trim() || null } }), { invalidate: ["listOrganizations"], onSuccess: () => toast.ok("Workspace saved") });
  const close = useApiMutation<void>(() => ({ operation: "closeOrganization", path: { organizationId: workspace.id } }), { invalidate: ["listOrganizations"] });
  const edit = c.can("OrganizationUpdate");
  return (
    <>
      <Section
        title="Workspace profile"
        footer={edit ? <Button variant="primary" disabled={!name.trim()} loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save</Button> : null}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" htmlFor="ws-n">
            <Input id="ws-n" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} disabled={!edit} />
          </Field>
          <Field label="Support email" htmlFor="ws-e" hint="Where CF Meet contacts you about incidents.">
            <Input id="ws-e" type="email" value={email} onChange={(e) => setEmail(e.target.value)} disabled={!edit} />
          </Field>
        </div>
        <DefinitionList
          className="mt-4"
          items={[
            ["Workspace ID", <Mono key="i">{workspace.id}</Mono>],
            ["State", <Badge key="s" tone={statusTone(workspace.state)} dot>{humanize(workspace.state)}</Badge>],
            ["Your role", humanize(workspace.myRole)],
            ["Created", formatTimestamp(workspace.createdAt)],
          ]}
        />
      </Section>
      {c.can("OrganizationClose") ? (
        <Card className="border-destructive/30">
          <CardHeader title="Close workspace" description="Every project is archived and every key stops working. This cannot be undone." actions={<Button variant="danger" onClick={() => setClosing(true)}>Close workspace</Button>} />
        </Card>
      ) : null}
      <ConfirmDialog
        open={closing}
        onOpenChange={setClosing}
        title="Close this workspace?"
        description={`Type ${workspace.displayName} to confirm.`}
        danger
        confirmLabel="Close workspace"
        confirmDisabled={confirmName !== workspace.displayName}
        loading={close.isPending}
        onConfirm={() => close.mutate(undefined, { onError: toast.error, onSuccess: () => (toast.ok("Workspace closed"), setClosing(false), router.replace("/")) })}
      >
        <Input aria-label="Workspace name" value={confirmName} onChange={(e) => setConfirmName(e.target.value)} />
      </ConfirmDialog>
    </>
  );
}

function KeyPolicyTab({ workspace }: { workspace: Workspace }) {
  const c = useConsole();
  const toast = useToast();
  const q = useApi<CredentialPolicy>({ operation: "getCredentialPolicy", path: { organizationId: workspace.id } });
  const [life, setLife] = React.useState("");
  const [overlap, setOverlap] = React.useState("");
  React.useEffect(() => {
    /* eslint-disable react-hooks/set-state-in-effect */
    if (q.data) {
      setLife(q.data.maxLifetimeDays?.toString() ?? "");
      setOverlap(q.data.maxRotationOverlapMinutes?.toString() ?? "");
    }
    /* eslint-enable react-hooks/set-state-in-effect */
  }, [q.data]);
  const save = useApiMutation<void>(() => ({ operation: "putCredentialPolicy", path: { organizationId: workspace.id }, body: { maxLifetimeDays: Number(life), maxRotationOverlapMinutes: Number(overlap) } }), { invalidate: ["getCredentialPolicy"], onSuccess: () => toast.ok("Key policy saved") });
  const edit = c.can("ProjectsManage");
  const valid = Number(life) >= 1 && Number(life) <= 730 && overlap !== "" && Number(overlap) >= 0 && Number(overlap) <= 10080;
  if (q.isLoading) return <Skeleton className="h-40" />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  return (
    <Section title="API key policy" description={q.data?.configured ? "Applies to every new and rotated key in this workspace." : "No policy yet: keys may live forever."} footer={edit ? <Button variant="primary" disabled={!valid} loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save policy</Button> : null}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Maximum key lifetime (days)" htmlFor="kp-life" hint="1–730">
          <Input id="kp-life" type="number" min={1} max={730} value={life} onChange={(e) => setLife(e.target.value)} disabled={!edit} />
        </Field>
        <Field label="Maximum rotation overlap (minutes)" htmlFor="kp-ov" hint="0–10080 (7 days)">
          <Input id="kp-ov" type="number" min={0} max={10080} value={overlap} onChange={(e) => setOverlap(e.target.value)} disabled={!edit} />
        </Field>
      </div>
    </Section>
  );
}

function SupportTab({ workspace }: { workspace: Workspace }) {
  const c = useConsole();
  const toast = useToast();
  const profile = useApi<SupportProfile>({ operation: "getSupportProfile", path: { organizationId: workspace.id } });
  const members = useApi<ListPage<Member>>({ operation: "listMembers", path: { organizationId: workspace.id }, query: { limit: 100 } });
  const [tech, setTech] = React.useState("");
  const [incident, setIncident] = React.useState("");
  React.useEffect(() => {
    /* eslint-disable react-hooks/set-state-in-effect */
    if (profile.data) {
      setTech(profile.data.primaryTechnicalContactMemberId ?? "");
      setIncident(profile.data.incidentContactMemberId ?? "");
    }
    /* eslint-enable react-hooks/set-state-in-effect */
  }, [profile.data]);
  const save = useApiMutation<void>(() => ({ operation: "putSupportProfile", path: { organizationId: workspace.id }, body: { primaryTechnicalContactMemberId: tech || null, incidentContactMemberId: incident || null } }), { invalidate: ["getSupportProfile"], onSuccess: () => toast.ok("Support contacts saved") });
  const edit = c.can("SupportProfileManage");
  const people = listOf(members.data).filter((m) => m.status === "ACTIVE");
  if (profile.isLoading) return <Skeleton className="h-40" />;
  if (profile.error) return <ErrorState error={profile.error} onRetry={() => profile.refetch()} />;
  const options = (
    <>
      <option value="">Not set</option>
      {people.map((m) => (
        <option key={m.id} value={m.id}>
          {m.displayName ?? m.email ?? m.userId}
        </option>
      ))}
    </>
  );
  return (
    <Section
      title="Support contacts"
      description={<>Support tier <strong>{humanize(profile.data?.supportTier)}</strong> · {humanize(profile.data?.productionStatus)}</>}
      footer={edit ? <Button variant="primary" loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save</Button> : null}
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Primary technical contact" htmlFor="sp-tech">
          <Select id="sp-tech" value={tech} onChange={(e) => setTech(e.target.value)} disabled={!edit}>
            {options}
          </Select>
        </Field>
        <Field label="Incident contact" htmlFor="sp-inc" hint="Reached first during outages.">
          <Select id="sp-inc" value={incident} onChange={(e) => setIncident(e.target.value)} disabled={!edit}>
            {options}
          </Select>
        </Field>
      </div>
    </Section>
  );
}

const ALERT_KINDS: { kind: AlertRuleKind; label: string; unit: string; help: string; def: number }[] = [
  { kind: "ERROR_RATE", label: "Error rate", unit: "% over 15 min", help: "Alert when the share of 4xx/5xx responses passes this.", def: 5 },
  { kind: "USAGE_PERCENT_OF_LIMIT", label: "Usage of a limit", unit: "% of limit", help: "Alert before a rate or daily limit is reached.", def: 80 },
  { kind: "WEBHOOK_FAILURES", label: "Webhook failures", unit: "failures in a row", help: "Alert when an endpoint keeps failing.", def: 5 },
  { kind: "KEY_EXPIRING", label: "Key expiring", unit: "days before", help: "Alert before an API key expires.", def: 14 },
];

function AlertsTab({ workspace }: { workspace: Workspace }) {
  const c = useConsole();
  const toast = useToast();
  const q = useApi<{ rules: AlertRule[] }>({ operation: "getAlertRules", path: { organizationId: workspace.id } });
  const [rules, setRules] = React.useState<AlertRule[]>([]);
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (q.data) setRules(ALERT_KINDS.map((k) => q.data!.rules.find((r) => r.kind === k.kind && !r.environmentId) ?? { kind: k.kind, enabled: false, threshold: k.def }).concat(q.data.rules.filter((r) => r.environmentId)));
  }, [q.data]);
  const save = useApiMutation<void>(() => ({ operation: "putAlertRules", path: { organizationId: workspace.id }, body: { rules } }), { invalidate: ["getAlertRules"], onSuccess: () => toast.ok("Alert rules saved") });
  const edit = c.can("OrganizationUpdate");
  if (q.isLoading) return <Skeleton className="h-48" />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  return (
    <Section title="Alert rules" description="Checked every 5 minutes. Firing alerts email owners and admins and appear under the bell." footer={edit ? <Button variant="primary" loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save rules</Button> : null}>
      <ul className="divide-y divide-border">
        {ALERT_KINDS.map((k) => {
          const r = rules.find((x) => x.kind === k.kind && !x.environmentId);
          if (!r) return null;
          const update = (patch: Partial<AlertRule>) => setRules((all) => all.map((x) => (x === r ? { ...x, ...patch } : x)));
          return (
            <li key={k.kind} className="flex flex-wrap items-center gap-3 py-3">
              <Switch checked={r.enabled} onCheckedChange={(v) => update({ enabled: v })} disabled={!edit} aria-label={`${k.label} alert`} />
              <div className="min-w-48 flex-1">
                <p className="text-[13px] font-medium">{k.label}</p>
                <p className="text-xs text-muted-foreground">{k.help}</p>
              </div>
              <div className="flex items-center gap-2">
                <Input type="number" min={0} className="w-24" value={r.threshold} onChange={(e) => update({ threshold: Number(e.target.value) })} disabled={!edit || !r.enabled} aria-label={`${k.label} threshold`} />
                <span className="w-32 text-xs text-muted-foreground">{k.unit}</span>
              </div>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

function SsoTab({ workspace }: { workspace: Workspace }) {
  const toast = useToast();
  const owner = workspace.myRole === "OWNER";
  const sso = useApi<OrganizationSso>(owner ? { operation: "getOrganizationSso", path: { organizationId: workspace.id } } : null);
  const domains = useApi<DataPage<SsoDomain>>(owner ? { operation: "listSsoDomains", path: { organizationId: workspace.id } } : null);
  const [form, setForm] = React.useState({ issuer: "", clientId: "", clientSecret: "", enabled: false, enforce: false });
  const [domain, setDomain] = React.useState("");
  const [del, setDel] = React.useState<string | null>(null);
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (sso.data) setForm({ issuer: sso.data.issuer ?? "", clientId: sso.data.clientId ?? "", clientSecret: "", enabled: sso.data.enabled, enforce: sso.data.enforce });
  }, [sso.data]);
  const save = useApiMutation<void>(
    () => ({ operation: "putOrganizationSso", path: { organizationId: workspace.id }, body: { issuer: form.issuer.trim(), clientId: form.clientId.trim(), enabled: form.enabled, enforce: form.enforce, ...(form.clientSecret ? { clientSecret: form.clientSecret } : {}) } }),
    { invalidate: ["getOrganizationSso"], onSuccess: () => (toast.ok("SSO saved"), setForm((f) => ({ ...f, clientSecret: "" }))) },
  );
  const add = useApiMutation<void>(() => ({ operation: "createSsoDomain", path: { organizationId: workspace.id }, body: { domain: domain.trim().toLowerCase() } }), { invalidate: ["listSsoDomains"], onSuccess: () => setDomain("") });
  const verify = useApiMutation<string, SsoDomain>((d) => ({ operation: "verifySsoDomain", path: { organizationId: workspace.id, domain: d } }), { invalidate: ["listSsoDomains"] });
  const remove = useApiMutation<string>((d) => ({ operation: "deleteSsoDomain", path: { organizationId: workspace.id, domain: d } }), { invalidate: ["listSsoDomains"] });
  if (!owner) return <Card><EmptyState icon={ShieldCheck} title="Only owners manage single sign-on" /></Card>;
  const issuerBad = form.issuer !== "" && !/^https:\/\/\S+$/.test(form.issuer);
  return (
    <>
      <Section
        title="Single sign-on (OIDC)"
        description="Members with an email in a verified domain sign in through your identity provider."
        footer={<Button variant="primary" disabled={!form.issuer || issuerBad || !form.clientId || (!sso.data?.clientSecretConfigured && !form.clientSecret)} loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save SSO</Button>}
      >
        {sso.isLoading ? (
          <Skeleton className="h-32" />
        ) : sso.error && !(sso.error instanceof PartnerApiError && sso.error.status === 404) ? (
          <ErrorState error={sso.error} onRetry={() => sso.refetch()} compact />
        ) : (
          <div className="grid gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Issuer URL" htmlFor="sso-iss" error={issuerBad ? "https:// only" : null}>
                <Input id="sso-iss" value={form.issuer} onChange={(e) => setForm({ ...form, issuer: e.target.value })} placeholder="https://login.example.com" />
              </Field>
              <Field label="Client ID" htmlFor="sso-cid">
                <Input id="sso-cid" value={form.clientId} onChange={(e) => setForm({ ...form, clientId: e.target.value })} />
              </Field>
            </div>
            <Field label="Client secret" htmlFor="sso-sec" hint={sso.data?.clientSecretConfigured ? "A secret is stored (sealed). Leave empty to keep it." : "Stored sealed; never shown again."}>
              <Input id="sso-sec" type="password" autoComplete="off" value={form.clientSecret} onChange={(e) => setForm({ ...form, clientSecret: e.target.value })} />
            </Field>
            <div className="flex flex-wrap gap-6">
              <label className="inline-flex items-center gap-2 text-[13px]">
                <Switch checked={form.enabled} onCheckedChange={(v) => setForm({ ...form, enabled: v })} /> Enabled
              </label>
              <label className="inline-flex items-center gap-2 text-[13px]">
                <Switch checked={form.enforce} onCheckedChange={(v) => setForm({ ...form, enforce: v })} /> Require SSO for verified domains
              </label>
            </div>
            <p className="text-xs text-muted-foreground">Redirect URI for your identity provider: <Mono>https://console.cfmeet.com/sso/callback</Mono></p>
          </div>
        )}
      </Section>
      <Card>
        <CardHeader title="Domains" description="Prove you own a domain with a DNS TXT record, then verify." />
        <form className="flex flex-wrap gap-2 border-b border-border px-4 py-3" onSubmit={(e) => (e.preventDefault(), domain.trim() && add.mutate(undefined, { onError: toast.error }))}>
          <Input aria-label="Domain" placeholder="example.com" className="w-64" value={domain} onChange={(e) => setDomain(e.target.value)} />
          <Button type="submit" loading={add.isPending} disabled={!domain.trim()}>
            <Plus /> Add domain
          </Button>
        </form>
        {domains.isLoading ? (
          <TableSkeleton rows={2} cols={3} />
        ) : listOf(domains.data).length === 0 ? (
          <EmptyState icon={Globe} title="No domains claimed" />
        ) : (
          <ul className="divide-y divide-border">
            {listOf(domains.data).map((d) => (
              <li key={d.domain} className="grid gap-2 px-4 py-3">
                <div className="flex items-center gap-3">
                  <Mono className="font-medium">{d.domain}</Mono>
                  <Badge tone={statusTone(d.status)} dot>{humanize(d.status)}</Badge>
                  <span className="flex-1" />
                  {d.status === "PENDING" ? (
                    <Button size="sm" loading={verify.isPending && verify.variables === d.domain} onClick={() => verify.mutate(d.domain, { onError: toast.error, onSuccess: (r) => (r.status === "VERIFIED" ? toast.ok("Domain verified") : toast.info("Record not found yet", "DNS changes can take a while. Try again later.")) })}>
                      Verify
                    </Button>
                  ) : null}
                  <Button size="iconSm" variant="ghost" aria-label={`Remove ${d.domain}`} onClick={() => setDel(d.domain)}>
                    <Trash2 />
                  </Button>
                </div>
                {d.status === "PENDING" ? (
                  <div className="text-xs text-muted-foreground">
                    Add a TXT record on <Mono>{d.domain}</Mono>:
                    <CopyField value={d.verificationRecord} label="TXT record" className="mt-1 max-w-xl" />
                  </div>
                ) : (
                  <p className="text-xs text-muted-foreground">Verified {formatTimestamp(d.verifiedAt)}</p>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <ConfirmDialog open={Boolean(del)} onOpenChange={(o) => !o && setDel(null)} title={`Remove ${del}?`} description="Members on this domain no longer use SSO." danger confirmLabel="Remove" loading={remove.isPending} onConfirm={() => del && remove.mutate(del, { onError: toast.error, onSuccess: () => setDel(null) })} />
    </>
  );
}

function SecurityTab({ workspace }: { workspace: Workspace }) {
  const toast = useToast();
  const owner = workspace.myRole === "OWNER";
  const q = useApi<SecurityPolicy>(owner ? { operation: "getSecurityPolicy", path: { organizationId: workspace.id } } : null);
  const [requireSso, setRequireSso] = React.useState(false);
  const [requireMfa, setRequireMfa] = React.useState(false);
  const [ranges, setRanges] = React.useState("");
  React.useEffect(() => {
    /* eslint-disable react-hooks/set-state-in-effect */
    if (q.data) {
      setRequireSso(q.data.requireSso);
      setRequireMfa(q.data.requireMfa);
      setRanges(q.data.allowedIpRanges.join("\n"));
    }
    /* eslint-enable react-hooks/set-state-in-effect */
  }, [q.data]);
  const list = ranges.split(/\s+/).map((s) => s.trim()).filter(Boolean);
  const bad = list.find((r) => !/^[0-9A-Fa-f:.]+\/[0-9]{1,3}$/.test(r));
  const save = useApiMutation<void>(() => ({ operation: "putSecurityPolicy", path: { organizationId: workspace.id }, body: { requireSso, requireMfa, allowedIpRanges: list } }), { invalidate: ["getSecurityPolicy"], onSuccess: () => toast.ok("Security policy saved") });
  if (!owner) return <Card><EmptyState icon={ShieldCheck} title="Only owners manage the security policy" /></Card>;
  if (q.isLoading) return <Skeleton className="h-48" />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  return (
    <Section title="Security policy" description="Applies to every member's console access to this workspace." footer={<Button variant="primary" disabled={Boolean(bad) || list.length > 20} loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save policy</Button>}>
      <div className="grid gap-4">
        <label className="flex items-start gap-3 text-[13px]">
          <Switch checked={requireSso} onCheckedChange={setRequireSso} className="mt-0.5" />
          <span>
            <span className="block font-medium">Require SSO</span>
            <span className="text-muted-foreground">Members in a verified domain must sign in with SSO.</span>
          </span>
        </label>
        <label className="flex items-start gap-3 text-[13px]">
          <Switch checked={requireMfa} onCheckedChange={setRequireMfa} className="mt-0.5" />
          <span>
            <span className="block font-medium">Require two-step verification</span>
            <span className="text-muted-foreground">Members without an authenticator app must set one up before using the console.</span>
          </span>
        </label>
        <Field label="Allowed networks (CIDR, one per line, up to 20)" htmlFor="sec-ip" error={bad ? `Not a CIDR range: ${bad}` : list.length > 20 ? "At most 20." : null} hint="Empty allows any network. Make sure your current network is included.">
          <Textarea id="sec-ip" value={ranges} onChange={(e) => setRanges(e.target.value)} className="font-mono text-[12px]" rows={4} placeholder="203.0.113.0/24" />
        </Field>
      </div>
    </Section>
  );
}

function WebsitesTab({ environment }: { environment: Environment }) {
  const c = useConsole();
  const toast = useToast();
  const q = useApi<AllowedOrigins>({ operation: "getAllowedOrigins", path: { environmentId: environment.id } });
  const [text, setText] = React.useState("");
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (q.data) setText(q.data.origins.join("\n"));
  }, [q.data]);
  const list = text.split(/\s+/).map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean);
  const bad = list.find((o) => !/^(https:\/\/[a-z0-9.-]+(:[1-9][0-9]{0,4})?|http:\/\/(localhost|127\.0\.0\.1)(:[1-9][0-9]{0,4})?)$/.test(o));
  const save = useApiMutation<void>(() => ({ operation: "putAllowedOrigins", path: { environmentId: environment.id }, body: { origins: [...new Set(list)] } }), { invalidate: ["getAllowedOrigins", "getProductionPrechecks"], onSuccess: () => toast.ok("Allowed websites saved") });
  const edit = c.can("AllowedOriginsManage");
  if (q.isLoading) return <Skeleton className="h-40" />;
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  return (
    <Section
      title="Allowed websites"
      description={<span className="inline-flex items-center gap-2">Origins where the web SDK may run with user tokens of this environment. <EnvBadge env={environment} /></span>}
      footer={edit ? <Button variant="primary" disabled={Boolean(bad) || list.length > 20} loading={save.isPending} onClick={() => save.mutate(undefined, { onError: toast.error })}>Save</Button> : null}
    >
      <Field label="Origins (one per line, up to 20)" htmlFor="ao" error={bad ? `Not an origin: ${bad} (lowercase https://host[:port], or http://localhost)` : list.length > 20 ? "At most 20." : null}>
        <Textarea id="ao" value={text} onChange={(e) => setText(e.target.value)} className="font-mono text-[12px]" rows={5} disabled={!edit} placeholder={"https://app.example.com\nhttp://localhost:3000"} />
      </Field>
    </Section>
  );
}

function PushTab({ environment }: { environment: Environment }) {
  const c = useConsole();
  const toast = useToast();
  const q = useApi<ListPage<PushCredential>>(c.can("PushCredentialsRead") ? { operation: "listPushCredentials", path: { environmentId: environment.id } } : null);
  const [adding, setAdding] = React.useState(false);
  const [del, setDel] = React.useState<PushCredential | null>(null);
  const verify = useApiMutation<string, PushCredential>((ref) => ({ operation: "verifyPushCredential", path: { environmentId: environment.id, credentialRef: ref } }), { invalidate: ["listPushCredentials"] });
  const remove = useApiMutation<string>((ref) => ({ operation: "deletePushCredential", path: { environmentId: environment.id, credentialRef: ref } }), { invalidate: ["listPushCredentials"] });
  if (!c.can("PushCredentialsRead")) return <Card><EmptyState icon={Smartphone} title="Owners and admins manage push keys" /></Card>;
  const items = listOf(q.data);
  return (
    <Card>
      <CardHeader
        title="Push keys"
        description={<span className="inline-flex items-center gap-2">APNs and FCM credentials so CF Meet can ring your mobile apps. <EnvBadge env={environment} /></span>}
        actions={c.can("PushCredentialsManage") && items.length < 3 ? <Button size="sm" onClick={() => setAdding(true)}><Plus /> Add push key</Button> : null}
      />
      {q.isLoading ? (
        <TableSkeleton rows={2} cols={4} />
      ) : q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : items.length === 0 ? (
        <EmptyState icon={Smartphone} title="No push keys" action={c.can("PushCredentialsManage") ? <Button onClick={() => setAdding(true)}>Add push key</Button> : undefined}>Upload an APNs .p8 key or an FCM service account to deliver incoming calls.</EmptyState>
      ) : (
        <ul className="divide-y divide-border">
          {items.map((p) => (
            <li key={p.credentialRef} className="flex flex-wrap items-center gap-3 px-4 py-3 text-[13px]">
              <Badge>{p.provider}{p.voip ? " VoIP" : ""}</Badge>
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{p.provider === "APNS" ? `${p.bundleId} · ${humanize(p.apnsHost)}` : p.projectId}</span>
                <span className="block text-xs text-muted-foreground">
                  {p.provider === "APNS" ? `Team ${p.teamId} · Key ${p.keyId}` : "Firebase project"} · fingerprint <Mono className="text-[11px]">{p.fingerprint.slice(0, 12)}…</Mono>
                </span>
              </span>
              <Badge tone={statusTone(p.status)} dot>{humanize(p.status)}</Badge>
              {p.lastError ? <Mono className="text-xs text-destructive">{p.lastError}</Mono> : null}
              {c.can("PushCredentialsManage") ? (
                <>
                  <Button size="sm" loading={verify.isPending && verify.variables === p.credentialRef} onClick={() => verify.mutate(p.credentialRef, { onError: toast.error, onSuccess: (r) => (r.status === "VERIFIED" ? toast.ok("Push key verified") : toast.info("Verification failed", r.lastError ?? undefined)) })}>
                    Verify
                  </Button>
                  <Button size="iconSm" variant="ghost" aria-label="Delete push key" onClick={() => setDel(p)}>
                    <Trash2 />
                  </Button>
                </>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      <AddPushDialog environment={environment} open={adding} onOpenChange={setAdding} />
      <ConfirmDialog open={Boolean(del)} onOpenChange={(o) => !o && setDel(null)} title="Delete push key?" description="Incoming-call pushes through it stop immediately." danger confirmLabel="Delete" loading={remove.isPending} onConfirm={() => del && remove.mutate(del.credentialRef, { onError: toast.error, onSuccess: () => setDel(null) })} />
    </Card>
  );
}

function AddPushDialog({ environment, open, onOpenChange }: { environment: Environment; open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [provider, setProvider] = React.useState<"APNS" | "FCM">("APNS");
  const [apns, setApns] = React.useState({ teamId: "", keyId: "", bundleId: "", voip: true, apnsHost: environment.kind === "PRODUCTION" ? "PRODUCTION" : "SANDBOX", p8: "" });
  const [fcm, setFcm] = React.useState({ projectId: "", serviceAccountJson: "" });
  const [key, setKey] = React.useState(() => newIdempotencyKey());
  const validApns = /^[A-Z0-9]{10}$/.test(apns.teamId) && /^[A-Z0-9]{10}$/.test(apns.keyId) && /^[A-Za-z0-9.-]{3,155}$/.test(apns.bundleId) && apns.p8.startsWith("-----BEGIN PRIVATE KEY-----");
  const validFcm = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(fcm.projectId) && fcm.serviceAccountJson.trim().startsWith("{");
  const create = useApiMutation<void, PushCredential>(
    () => ({ operation: "createPushCredential", path: { environmentId: environment.id }, body: provider === "APNS" ? { provider, ...apns, p8: apns.p8.trim() } : { provider, projectId: fcm.projectId, serviceAccountJson: fcm.serviceAccountJson.trim() }, idempotencyKey: key }),
    {
      invalidate: ["listPushCredentials"],
      onSuccess: () => {
        toast.ok("Push key added", "Verify it to send a test push.");
        setApns((a) => ({ ...a, p8: "" }));
        setFcm((f) => ({ ...f, serviceAccountJson: "" }));
        setKey(newIdempotencyKey());
        onOpenChange(false);
      },
    },
  );
  async function readFile(e: React.ChangeEvent<HTMLInputElement>, apply: (text: string) => void) {
    const file = e.target.files?.[0];
    if (file && file.size <= 16384) apply(await file.text());
    e.target.value = "";
  }
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Add push key"
      description="The private key is sealed on upload and never shown again."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" disabled={provider === "APNS" ? !validApns : !validFcm} loading={create.isPending} onClick={() => create.mutate(undefined, { onError: toast.error })}>
            Upload
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        <Field label="Provider" htmlFor="push-p">
          <Select id="push-p" value={provider} onChange={(e) => setProvider(e.target.value as "APNS" | "FCM")}>
            <option value="APNS">Apple Push Notification service (APNs)</option>
            <option value="FCM">Firebase Cloud Messaging (FCM)</option>
          </Select>
        </Field>
        {provider === "APNS" ? (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Team ID" htmlFor="push-team">
                <Input id="push-team" value={apns.teamId} onChange={(e) => setApns({ ...apns, teamId: e.target.value.toUpperCase() })} maxLength={10} className="font-mono" />
              </Field>
              <Field label="Key ID" htmlFor="push-key">
                <Input id="push-key" value={apns.keyId} onChange={(e) => setApns({ ...apns, keyId: e.target.value.toUpperCase() })} maxLength={10} className="font-mono" />
              </Field>
            </div>
            <Field label="Bundle ID" htmlFor="push-bundle">
              <Input id="push-bundle" value={apns.bundleId} onChange={(e) => setApns({ ...apns, bundleId: e.target.value })} className="font-mono" placeholder="com.example.app" />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="APNs host" htmlFor="push-host">
                <Select id="push-host" value={apns.apnsHost} onChange={(e) => setApns({ ...apns, apnsHost: e.target.value })}>
                  <option value="SANDBOX">Sandbox (development builds)</option>
                  <option value="PRODUCTION">Production</option>
                </Select>
              </Field>
              <label className="mt-6 flex items-center gap-2 text-[13px]">
                <Checkbox checked={apns.voip} onCheckedChange={(v) => setApns({ ...apns, voip: v === true })} /> VoIP pushes (CallKit)
              </label>
            </div>
            <Field label=".p8 private key" htmlFor="push-p8">
              <input type="file" accept=".p8,text/plain" className="text-xs" onChange={(e) => readFile(e, (t) => setApns((a) => ({ ...a, p8: t })))} aria-label="Upload .p8 file" />
              <Textarea id="push-p8" value={apns.p8} onChange={(e) => setApns({ ...apns, p8: e.target.value })} className="font-mono text-[11px]" rows={4} placeholder="-----BEGIN PRIVATE KEY-----" autoComplete="off" spellCheck={false} />
            </Field>
          </>
        ) : (
          <>
            <Field label="Firebase project ID" htmlFor="push-fp">
              <Input id="push-fp" value={fcm.projectId} onChange={(e) => setFcm({ ...fcm, projectId: e.target.value })} className="font-mono" />
            </Field>
            <Field label="Service account JSON" htmlFor="push-sa">
              <input type="file" accept=".json,application/json" className="text-xs" onChange={(e) => readFile(e, (t) => setFcm((f) => ({ ...f, serviceAccountJson: t })))} aria-label="Upload service account JSON" />
              <Textarea id="push-sa" value={fcm.serviceAccountJson} onChange={(e) => setFcm({ ...fcm, serviceAccountJson: e.target.value })} className="font-mono text-[11px]" rows={5} autoComplete="off" spellCheck={false} />
            </Field>
          </>
        )}
      </div>
    </Dialog>
  );
}
