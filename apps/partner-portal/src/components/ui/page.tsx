"use client";

import { FolderKanban, Layers } from "lucide-react";
import Link from "next/link";
import * as React from "react";

import { useConsole } from "@/lib/console";
import type { Environment, Project, Workspace } from "@/lib/partner/types";

import { EmptyState, ErrorState } from "./feedback";
import { Badge, Button, cn, Skeleton } from "./primitives";

export function Page({ children, className, wide }: { children: React.ReactNode; className?: string; wide?: boolean }) {
  return <div className={cn("mx-auto w-full px-4 py-5 sm:px-6 lg:py-6", wide ? "max-w-[1400px]" : "max-w-6xl", className)}>{children}</div>;
}

export function PageHeader({ title, description, actions, meta }: { title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; meta?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
          {meta}
        </div>
        {description ? <p className="mt-0.5 max-w-2xl text-[13px] text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Toolbar({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("flex flex-wrap items-center gap-2 border-b border-border px-3 py-2", className)}>{children}</div>;
}

export function Tabs({ tabs, value, onChange, className }: { tabs: { value: string; label: string; count?: number }[]; value: string; onChange: (v: string) => void; className?: string }) {
  return (
    <div role="tablist" className={cn("mb-4 flex gap-1 overflow-x-auto border-b border-border", className)}>
      {tabs.map((t) => (
        <button
          key={t.value}
          type="button"
          role="tab"
          aria-selected={value === t.value}
          onClick={() => onChange(t.value)}
          className={cn("-mb-px inline-flex h-9 shrink-0 items-center gap-1.5 border-b-2 border-transparent px-2.5 text-[13px] text-muted-foreground hover:text-foreground", value === t.value && "border-primary font-medium text-foreground")}
        >
          {t.label}
          {t.count != null ? <span className="rounded bg-muted px-1 text-[11px] tabular">{t.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function EnvBadge({ env }: { env: Environment | null }) {
  if (!env) return null;
  return (
    <Badge tone={env.kind === "PRODUCTION" ? "ok" : "warn"} dot>
      {env.kind === "PRODUCTION" ? "Production" : env.kind === "TEST" ? "Test" : "Sandbox"}
    </Badge>
  );
}

type Ready = { workspace: Workspace; project: Project; environment: Environment };

/**
 * Renders children only when a workspace, project and environment are selected;
 * otherwise a skeleton, error or an empty state that says what to do next.
 */
export function RequireEnvironment({ children, needs = "environment" }: { children: (ready: Ready) => React.ReactNode; needs?: "workspace" | "project" | "environment" }) {
  const c = useConsole();
  if (c.workspacesLoading || (c.workspace && c.projectsLoading)) {
    return (
      <Page>
        <Skeleton className="mb-3 h-6 w-48" />
        <Skeleton className="h-64 w-full" />
      </Page>
    );
  }
  if (c.workspacesError) return <ErrorState error={c.workspacesError} onRetry={c.refresh} />;
  if (!c.workspace) {
    return (
      <Page>
        <EmptyState icon={Layers} title="Create your first workspace" action={<Button variant="primary" asChild><Link href="/?createWorkspace=1">Create workspace</Link></Button>}>
          A workspace holds your projects, API keys and team.
        </EmptyState>
      </Page>
    );
  }
  if (needs === "workspace") return <>{children({ workspace: c.workspace, project: c.project as Project, environment: c.environment as Environment })}</>;
  if (!c.project) {
    return (
      <Page>
        <EmptyState icon={FolderKanban} title="Create a project" action={<Button variant="primary" asChild><Link href="/projects?create=1">Create project</Link></Button>}>
          Projects group environments, keys and webhooks for one integration.
        </EmptyState>
      </Page>
    );
  }
  if (needs === "project") return <>{children({ workspace: c.workspace, project: c.project, environment: c.environment as Environment })}</>;
  if (!c.environment) {
    return (
      <Page>
        <EmptyState icon={FolderKanban} title="This project has no sandbox yet" action={<Button variant="primary" asChild><Link href={`/projects/${c.project.id}`}>Open project</Link></Button>}>
          Add a Sandbox environment to the project to create keys and webhooks.
        </EmptyState>
      </Page>
    );
  }
  return <>{children({ workspace: c.workspace, project: c.project, environment: c.environment })}</>;
}

export function StatTile({ label, value, sub, href, tone }: { label: string; value: React.ReactNode; sub?: React.ReactNode; href?: string; tone?: "bad" | "warn" }) {
  const body = (
    <>
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={cn("mt-1 text-2xl font-semibold tracking-tight tabular", tone === "bad" && "text-destructive", tone === "warn" && "text-warning")}>{value}</p>
      {sub ? <p className="mt-0.5 text-xs text-muted-foreground">{sub}</p> : null}
    </>
  );
  const cls = "block rounded-lg border border-border bg-card p-4";
  return href ? (
    <Link href={href} className={cn(cls, "transition-colors hover:border-primary/40 hover:bg-hover")}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}
