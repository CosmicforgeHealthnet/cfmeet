"use client";

import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Bell, Check, ChevronsUpDown, Lock, LogOut, Menu as MenuIcon, Monitor, Moon, Plus, Search, ShieldCheck, Sun, User, X } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import * as React from "react";

import { EmptyState, useToast } from "@/components/ui/feedback";
import { Dialog, Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger, Popover, PopoverContent, PopoverTrigger } from "@/components/ui/overlays";
import { Badge, Button, Field, Input, Kbd, Spinner, Tip, cn } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { useApi, useApiMutation } from "@/lib/hooks";
import { listOf, newIdempotencyKey } from "@/lib/partner/client";
import { activeHref, NAV_ITEMS } from "@/lib/partner/navigation";
import { formatRelative, notificationTarget } from "@/lib/partner/presentation";
import type { DataPage, PartnerNotification, PlatformStatus, Workspace } from "@/lib/partner/types";
import { useSession } from "@/lib/session";

import { CommandMenuProvider, useCommandMenu } from "./CommandMenu";
import { NAV_ICONS } from "./icons";

export function AppShell({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = React.useState(false);
  const pathname = usePathname();
  React.useEffect(() => {
    // Close the mobile navigation after navigating.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setMobileOpen(false);
  }, [pathname]);

  return (
    <CommandMenuProvider>
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-[70] focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-primary-foreground">
        Skip to content
      </a>
      <div className="flex min-h-dvh">
        <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 border-r border-sidebar-border bg-sidebar lg:block">
          <Sidebar />
        </aside>
        {mobileOpen ? (
          <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
            <div className="absolute inset-0 bg-black/40" onClick={() => setMobileOpen(false)} />
            <aside className="absolute inset-y-0 left-0 w-64 border-r border-sidebar-border bg-sidebar shadow-xl animate-in slide-in-from-left">
              <Button variant="ghost" size="iconSm" className="absolute right-2 top-3" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
                <X />
              </Button>
              <Sidebar />
            </aside>
          </div>
        ) : null}
        <div className="flex min-w-0 flex-1 flex-col">
          <TopBar onMenu={() => setMobileOpen(true)} />
          <StatusBanner />
          <main id="main" className="min-w-0 flex-1">
            {children}
          </main>
        </div>
      </div>
    </CommandMenuProvider>
  );
}

function Sidebar() {
  const pathname = usePathname();
  const active = activeHref(pathname);
  return (
    <nav className="flex h-full flex-col" aria-label="Main">
      <Link href="/" className="flex h-12 items-center gap-2 px-4">
        <Image src="/CFLogo.png" alt="" width={22} height={22} className="rounded" priority />
        <span className="text-[13px] font-semibold tracking-tight">
          CF Meet <span className="font-normal text-muted-foreground">Partner Portal</span>
        </span>
      </Link>
      <ul className="flex-1 space-y-0.5 overflow-y-auto px-2 py-2">
        {NAV_ITEMS.map((item) => {
          const Icon = NAV_ICONS[item.icon];
          const on = active === item.href;
          return (
            <li key={item.href}>
              <Link
                href={item.href}
                aria-current={on ? "page" : undefined}
                className={cn("flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13px] text-muted-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground", on && "bg-sidebar-accent font-medium text-foreground")}
              >
                <Icon className={cn("size-4", on && "text-primary")} />
                {item.label}
              </Link>
            </li>
          );
        })}
      </ul>
      <div className="border-t border-sidebar-border p-2">
        <Link href="/docs" className={cn("flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13px] text-muted-foreground hover:bg-sidebar-accent hover:text-foreground", active === "/docs" && "bg-sidebar-accent text-foreground")}>
          <NAV_ICONS.docs className="size-4" /> Docs
        </Link>
        <SidebarAccount />
      </div>
    </nav>
  );
}

function SidebarAccount() {
  const { account } = useSession();
  if (!account) return null;
  return (
    <Link href="/account" className="mt-1 flex items-center gap-2.5 rounded-md px-2.5 py-1.5 hover:bg-sidebar-accent">
      <Avatar name={account.displayName} />
      <span className="min-w-0">
        <span className="block truncate text-[13px] font-medium">{account.displayName}</span>
        <span className="block truncate text-[11px] text-muted-foreground">{account.email}</span>
      </span>
    </Link>
  );
}

export function Avatar({ name, className }: { name: string | null | undefined; className?: string }) {
  const initials = (name ?? "?")
    .split(/\s+/)
    .map((s) => s[0])
    .filter(Boolean)
    .slice(0, 2)
    .join("")
    .toUpperCase();
  return <span className={cn("grid size-6 shrink-0 place-items-center rounded-full bg-primary/15 text-[10px] font-semibold text-primary", className)} aria-hidden>{initials || "?"}</span>;
}

function TopBar({ onMenu }: { onMenu: () => void }) {
  const cmd = useCommandMenu();
  return (
    <header className="sticky top-0 z-40 flex h-12 items-center gap-2 border-b border-border bg-background/85 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/70 sm:px-4">
      <Button variant="ghost" size="icon" className="lg:hidden" onClick={onMenu} aria-label="Open navigation">
        <MenuIcon />
      </Button>
      <WorkspaceSwitcher />
      <EnvironmentSwitch />
      <div className="flex-1" />
      <button
        type="button"
        onClick={() => cmd?.open()}
        className="hidden h-8 w-56 items-center gap-2 rounded-md border border-border bg-card px-2.5 text-[13px] text-muted-foreground shadow-xs hover:bg-hover md:flex"
      >
        <Search className="size-3.5" />
        <span className="flex-1 text-left">Search or jump to…</span>
        <Kbd>Ctrl K</Kbd>
      </button>
      <Button variant="ghost" size="icon" className="md:hidden" onClick={() => cmd?.open()} aria-label="Search">
        <Search />
      </Button>
      <NotificationsBell />
      <ThemeToggle />
      <AccountMenu />
    </header>
  );
}

function WorkspaceSwitcher() {
  const c = useConsole();
  const [creating, setCreating] = React.useState(false);
  return (
    <>
      <Menu>
        <MenuTrigger asChild>
          <button type="button" className="flex h-8 min-w-0 max-w-[46vw] items-center gap-1.5 rounded-md px-2 text-[13px] font-medium hover:bg-muted sm:max-w-xs" aria-label="Switch workspace or project">
            <span className="grid size-5 shrink-0 place-items-center rounded bg-foreground text-[10px] font-semibold text-background">{(c.workspace?.displayName ?? "?").slice(0, 1).toUpperCase()}</span>
            <span className="truncate">{c.workspace?.displayName ?? (c.workspacesLoading ? "Loading…" : "No workspace")}</span>
            {c.project ? (
              <>
                <span className="text-muted-foreground">/</span>
                <span className="truncate text-muted-foreground">{c.project.displayName}</span>
              </>
            ) : null}
            <ChevronsUpDown className="size-3.5 shrink-0 text-muted-foreground" />
          </button>
        </MenuTrigger>
        <MenuContent align="start" className="w-72">
          <MenuLabel>Workspaces</MenuLabel>
          {c.workspaces.map((w) => (
            <MenuItem key={w.id} onSelect={() => c.setWorkspace(w.id)}>
              <span className="min-w-0 flex-1 truncate">{w.displayName}</span>
              <span className="text-[11px] text-muted-foreground">{w.myRole?.toLowerCase()}</span>
              {c.workspace?.id === w.id ? <Check className="!text-primary" /> : null}
            </MenuItem>
          ))}
          <MenuItem onSelect={() => setCreating(true)}>
            <Plus /> Create workspace
          </MenuItem>
          {c.projects.length ? (
            <>
              <MenuSeparator />
              <MenuLabel>Projects</MenuLabel>
              {c.projects.map((p) => (
                <MenuItem key={p.id} onSelect={() => c.setProject(p.id)}>
                  <span className="min-w-0 flex-1 truncate">{p.displayName}</span>
                  {c.project?.id === p.id ? <Check className="!text-primary" /> : null}
                </MenuItem>
              ))}
            </>
          ) : null}
        </MenuContent>
      </Menu>
      <CreateWorkspaceDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}

export function CreateWorkspaceDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const c = useConsole();
  const toast = useToast();
  const [name, setName] = React.useState("");
  const [key] = React.useState(() => newIdempotencyKey());
  const create = useApiMutation<string, Workspace>((displayName) => ({ operation: "createOrganization", body: { displayName }, idempotencyKey: key }), {
    invalidate: ["listOrganizations"],
    onSuccess: (w) => {
      c.setWorkspace(w.id);
      toast.ok("Workspace created", w.displayName);
      onOpenChange(false);
      setName("");
    },
  });
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Create workspace"
      description="A workspace holds projects, keys and team members. You become its owner."
      size="sm"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" form="create-workspace" type="submit" loading={create.isPending} disabled={!name.trim()}>
            Create
          </Button>
        </>
      }
    >
      <form
        id="create-workspace"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate(name.trim(), { onError: toast.error });
        }}
      >
        <Field label="Name" htmlFor="ws-name">
          <Input id="ws-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} autoFocus placeholder="Acme Health" />
        </Field>
      </form>
    </Dialog>
  );
}

function EnvironmentSwitch() {
  const c = useConsole();
  const segment = (mode: "SANDBOX" | "PRODUCTION", label: string) => {
    const locked = mode === "PRODUCTION" && !c.productionUnlocked;
    const on = c.mode === mode;
    const button = (
      <button
        type="button"
        aria-pressed={on}
        aria-disabled={locked}
        onClick={() => (!locked ? c.setMode(mode) : undefined)}
        className={cn(
          "inline-flex h-6 items-center gap-1 rounded px-2 text-xs font-medium transition-colors",
          on ? (mode === "PRODUCTION" ? "bg-card text-foreground shadow-xs ring-1 ring-border" : "bg-card text-foreground shadow-xs ring-1 ring-border") : "text-muted-foreground hover:text-foreground",
          locked && "cursor-not-allowed opacity-60 hover:text-muted-foreground",
        )}
      >
        {mode === "SANDBOX" ? <span className={cn("size-1.5 rounded-full", on ? "bg-warning" : "bg-muted-foreground/50")} /> : locked ? <Lock className="size-3" /> : <span className={cn("size-1.5 rounded-full", on ? "bg-success" : "bg-muted-foreground/50")} />}
        {label}
      </button>
    );
    return locked ? (
      <Tip content="Production unlocks when CF Meet approves your go-live request.">
        <span>{button}</span>
      </Tip>
    ) : (
      button
    );
  };
  return (
    <div className="flex items-center gap-0.5 rounded-md bg-muted p-0.5" role="group" aria-label="Environment">
      {segment("SANDBOX", "Sandbox")}
      {segment("PRODUCTION", "Production")}
    </div>
  );
}

function NotificationsBell() {
  const router = useRouter();
  const toast = useToast();
  const q = useApi<DataPage<PartnerNotification>>({ operation: "listPartnerNotifications", query: { limit: 30 } }, { poll: 60_000 });
  const items = listOf(q.data);
  const unread = items.filter((n) => !n.readAt).length;
  const mark = useApiMutation<{ ids?: string[]; all?: boolean }>((body) => ({ operation: "markPartnerNotificationsRead", body }), { invalidate: ["listPartnerNotifications"] });
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"} className="relative">
          <Bell />
          {unread ? <span className="absolute right-1.5 top-1.5 size-2 rounded-full bg-primary ring-2 ring-background" /> : null}
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-[min(380px,calc(100vw-1rem))] p-0">
        <div className="flex items-center justify-between border-b border-border px-3 py-2">
          <p className="text-[13px] font-semibold">Notifications</p>
          {unread ? (
            <Button size="sm" variant="ghost" onClick={() => mark.mutate({ all: true }, { onError: toast.error })}>
              Mark all read
            </Button>
          ) : null}
        </div>
        <div className="max-h-96 overflow-y-auto">
          {q.isLoading ? (
            <div className="grid place-items-center py-8">
              <Spinner />
            </div>
          ) : items.length === 0 ? (
            <EmptyState icon={Bell} title="You're all caught up">
              Alerts, go-live decisions and invitations show up here.
            </EmptyState>
          ) : (
            <ul className="divide-y divide-border">
              {items.map((n) => (
                <li key={n.id}>
                  <button
                    type="button"
                    className="flex w-full gap-2.5 px-3 py-2.5 text-left hover:bg-hover"
                    onClick={() => {
                      if (!n.readAt) mark.mutate({ ids: [n.id] });
                      const t = notificationTarget(n.link);
                      if (t && "internal" in t) router.push(t.internal);
                      else if (t) window.open(t.external, "_blank", "noopener,noreferrer");
                    }}
                  >
                    <span className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", n.readAt ? "bg-transparent" : "bg-primary")} />
                    <span className="min-w-0">
                      <span className="block text-[13px] font-medium">{n.title}</span>
                      <span className="line-clamp-2 block text-xs text-muted-foreground">{n.body}</span>
                      <span className="mt-0.5 block text-[11px] text-muted-foreground">{formatRelative(n.createdAt)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="border-t border-border px-3 py-2 text-right">
          <Link href="/alerts" className="text-xs text-primary hover:underline">
            View alerts
          </Link>
        </div>
      </PopoverContent>
    </Popover>
  );
}

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  return (
    <Menu>
      <MenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="Theme">
          <Sun className="dark:hidden" />
          <Moon className="hidden dark:block" />
        </Button>
      </MenuTrigger>
      <MenuContent className="min-w-36">
        {(
          [
            ["light", "Light", Sun],
            ["dark", "Dark", Moon],
            ["system", "System", Monitor],
          ] as const
        ).map(([value, label, Icon]) => (
          <MenuItem key={value} onSelect={() => setTheme(value)}>
            <Icon /> <span className="flex-1">{label}</span>
            {theme === value ? <Check className="!text-primary" /> : null}
          </MenuItem>
        ))}
      </MenuContent>
    </Menu>
  );
}

function AccountMenu() {
  const { account, signOut } = useSession();
  const router = useRouter();
  const qc = useQueryClient();
  return (
    <Menu>
      <MenuTrigger asChild>
        <button type="button" className="rounded-full focus-visible:outline-2 focus-visible:outline-ring" aria-label="Account menu">
          <Avatar name={account?.displayName} className="size-7 text-[11px]" />
        </button>
      </MenuTrigger>
      <MenuContent className="w-60">
        {account ? (
          <div className="px-2 py-1.5">
            <p className="truncate text-[13px] font-medium">{account.displayName}</p>
            <p className="truncate text-xs text-muted-foreground">{account.email}</p>
          </div>
        ) : null}
        <MenuSeparator />
        <MenuItem onSelect={() => router.push("/account")}>
          <User /> Account
        </MenuItem>
        <MenuItem onSelect={() => router.push("/account/security")}>
          <ShieldCheck /> Security
        </MenuItem>
        <MenuSeparator />
        <MenuItem
          onSelect={async () => {
            await signOut();
            qc.clear();
            router.replace("/sign-in");
          }}
        >
          <LogOut /> Sign out
        </MenuItem>
      </MenuContent>
    </Menu>
  );
}

export function StatusBanner() {
  const q = useApi<PlatformStatus>({ operation: "getPlatformStatus" }, { poll: 120_000 });
  const s = q.data;
  if (!s || s.status === "OPERATIONAL") return null;
  const open = s.incidents.filter((i) => !i.resolvedAt);
  return (
    <div role="status" className={cn("flex items-center gap-2 border-b px-4 py-2 text-[13px]", s.status === "OUTAGE" ? "border-destructive/30 bg-destructive/10" : "border-warning/30 bg-warning/10")}>
      <AlertTriangle className={cn("size-4 shrink-0", s.status === "OUTAGE" ? "text-destructive" : "text-warning")} />
      <span className="font-medium">{s.status === "OUTAGE" ? "Service outage" : "Degraded performance"}</span>
      <span className="truncate text-muted-foreground">{open[0]?.title ?? "We're investigating."}</span>
      <Link href="/support#status" className="ml-auto shrink-0 text-xs text-primary hover:underline">
        Details
      </Link>
      <Badge tone={s.status === "OUTAGE" ? "bad" : "warn"} className="hidden sm:inline-flex">
        {open.length} open
      </Badge>
    </div>
  );
}
