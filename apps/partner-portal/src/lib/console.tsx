"use client";

import { useQueryClient } from "@tanstack/react-query";
import * as React from "react";

import { useApi } from "@/lib/hooks";
import { listOf } from "@/lib/partner/client";
import { can, type ConsoleAction } from "@/lib/partner/permissions";
import { readPreference, writePreference } from "@/lib/partner/preferences";
import type { Environment, Page, Project, Workspace } from "@/lib/partner/types";

export type Mode = "SANDBOX" | "PRODUCTION";

type ConsoleValue = {
  workspaces: Workspace[];
  workspacesLoading: boolean;
  workspacesError: unknown;
  workspace: Workspace | null;
  setWorkspace: (id: string) => void;
  projects: Project[];
  projectsLoading: boolean;
  project: Project | null;
  setProject: (id: string) => void;
  environments: Environment[];
  /** The environment of the selected mode (SANDBOX falls back to TEST). */
  environment: Environment | null;
  sandbox: Environment | null;
  production: Environment | null;
  /** Production is selectable once its environment exists and go-live is approved. */
  productionUnlocked: boolean;
  mode: Mode;
  setMode: (m: Mode) => void;
  can: (action: ConsoleAction) => boolean;
  refresh: () => void;
};

const ConsoleContext = React.createContext<ConsoleValue | null>(null);

const UNLOCKED_STATES = new Set(["APPROVED", "LIVE"]);

export function ConsoleProvider({ children }: { children: React.ReactNode }) {
  const qc = useQueryClient();
  const [workspaceId, setWorkspaceId] = React.useState<string | null>(null);
  const [projectId, setProjectId] = React.useState<string | null>(null);
  const [mode, setModeState] = React.useState<Mode>("SANDBOX");

  React.useEffect(() => {
    // Restore saved selection after hydration (browser storage is client-only).
    /* eslint-disable react-hooks/set-state-in-effect */
    setWorkspaceId(readPreference("workspace"));
    setProjectId(readPreference("project"));
    setModeState(readPreference("mode") === "PRODUCTION" ? "PRODUCTION" : "SANDBOX");
    /* eslint-enable react-hooks/set-state-in-effect */
  }, []);

  const orgs = useApi<Page<Workspace>>({ operation: "listOrganizations", query: { limit: 100 } });
  const workspaces = React.useMemo(() => listOf(orgs.data).filter((w) => w.state !== "CLOSED"), [orgs.data]);
  const workspace = workspaces.find((w) => w.id === workspaceId) ?? workspaces[0] ?? null;

  const projectsQ = useApi<Page<Project>>(workspace ? { operation: "listProjects", path: { organizationId: workspace.id }, query: { limit: 100 } } : null);
  const projects = React.useMemo(() => listOf(projectsQ.data).filter((p) => p.status !== "ARCHIVED"), [projectsQ.data]);
  const project = projects.find((p) => p.id === projectId) ?? projects[0] ?? null;

  const envQ = useApi<Page<Environment>>(project ? { operation: "listEnvironments", path: { projectId: project.id }, query: { limit: 100 } } : null);
  const environments = React.useMemo(() => listOf(envQ.data), [envQ.data]);
  const sandbox = environments.find((e) => e.kind === "SANDBOX") ?? environments.find((e) => e.kind === "TEST") ?? null;
  const production = environments.find((e) => e.kind === "PRODUCTION") ?? null;
  const productionUnlocked = Boolean(production && UNLOCKED_STATES.has(production.productionAccessState));
  const effectiveMode: Mode = mode === "PRODUCTION" && productionUnlocked ? "PRODUCTION" : "SANDBOX";
  const environment = effectiveMode === "PRODUCTION" ? production : sandbox;

  const setWorkspace = React.useCallback((id: string) => {
    setWorkspaceId(id);
    setProjectId(null);
    writePreference("workspace", id);
    writePreference("project", null);
  }, []);
  const setProject = React.useCallback((id: string) => {
    setProjectId(id);
    writePreference("project", id);
  }, []);
  const setMode = React.useCallback((m: Mode) => {
    setModeState(m);
    writePreference("mode", m);
  }, []);

  const value = React.useMemo<ConsoleValue>(
    () => ({
      workspaces,
      workspacesLoading: orgs.isLoading,
      workspacesError: orgs.error,
      workspace,
      setWorkspace,
      projects,
      projectsLoading: projectsQ.isLoading,
      project,
      setProject,
      environments,
      environment,
      sandbox,
      production,
      productionUnlocked,
      mode: effectiveMode,
      setMode,
      can: (action) => can(workspace, action),
      refresh: () => void qc.invalidateQueries(),
    }),
    [workspaces, orgs.isLoading, orgs.error, workspace, setWorkspace, projects, projectsQ.isLoading, project, setProject, environments, environment, sandbox, production, productionUnlocked, effectiveMode, setMode, qc],
  );
  return <ConsoleContext.Provider value={value}>{children}</ConsoleContext.Provider>;
}

export function useConsole(): ConsoleValue {
  const ctx = React.useContext(ConsoleContext);
  if (!ctx) throw new Error("useConsole outside ConsoleProvider");
  return ctx;
}
