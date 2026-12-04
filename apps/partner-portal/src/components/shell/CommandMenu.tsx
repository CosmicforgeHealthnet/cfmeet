"use client";

import { useQueryClient } from "@tanstack/react-query";
import { CornerDownLeft, FolderKanban, KeyRound, Plus, Search, Webhook } from "lucide-react";
import { useRouter } from "next/navigation";
import { Dialog as RDialog } from "radix-ui";
import * as React from "react";

import { Kbd, cn } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { listOf } from "@/lib/partner/client";
import { matches, NAV_ITEMS, SECONDARY_ITEMS } from "@/lib/partner/navigation";
import type { ConsoleWebhook, Credential, Page } from "@/lib/partner/types";

import { NAV_ICONS } from "./icons";

type Entry = { id: string; group: string; label: string; hint?: string; icon: React.ComponentType<{ className?: string }>; keywords?: string; run: () => void };

const CommandContext = React.createContext<{ open: () => void } | null>(null);
export function useCommandMenu() {
  return React.useContext(CommandContext);
}

export function CommandMenuProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const value = React.useMemo(() => ({ open: () => setOpen(true) }), []);
  return (
    <CommandContext.Provider value={value}>
      {children}
      <CommandMenu open={open} onOpenChange={setOpen} />
    </CommandContext.Provider>
  );
}

function CommandMenu({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const router = useRouter();
  const qc = useQueryClient();
  const c = useConsole();
  const [query, setQuery] = React.useState("");
  const [index, setIndex] = React.useState(0);
  const listRef = React.useRef<HTMLDivElement>(null);

  const go = React.useCallback(
    (href: string) => {
      onOpenChange(false);
      router.push(href);
    },
    [onOpenChange, router],
  );

  const entries = React.useMemo<Entry[]>(() => {
    if (!open) return [];
    const out: Entry[] = [];
    for (const item of [...NAV_ITEMS, ...SECONDARY_ITEMS]) {
      out.push({ id: `nav:${item.href}`, group: "Go to", label: item.label, icon: NAV_ICONS[item.icon], keywords: item.keywords, run: () => go(item.href) });
    }
    out.push(
      { id: "act:key", group: "Actions", label: "Create API key", icon: Plus, keywords: "new credential", run: () => go("/keys?create=1") },
      { id: "act:webhook", group: "Actions", label: "Add webhook endpoint", icon: Plus, keywords: "new subscription", run: () => go("/webhooks?create=1") },
      { id: "act:project", group: "Actions", label: "Create project", icon: Plus, run: () => go("/projects?create=1") },
      { id: "act:invite", group: "Actions", label: "Invite a teammate", icon: Plus, keywords: "member", run: () => go("/team?invite=1") },
      { id: "act:ticket", group: "Actions", label: "Open a support ticket", icon: Plus, run: () => go("/support?create=1") },
    );
    for (const p of c.projects) {
      out.push({ id: `project:${p.id}`, group: "Projects", label: p.displayName, hint: p.status, icon: FolderKanban, run: () => go(`/projects/${p.id}`) });
    }
    // Keys and webhooks already loaded for the current environment (no extra requests).
    for (const [key, data] of qc.getQueriesData<Page<Credential>>({ queryKey: ["listCredentials"] })) {
      void key;
      for (const k of listOf(data)) {
        out.push({ id: `key:${k.id}`, group: "API keys", label: k.label || k.publicId || k.id, hint: k.masked ?? undefined, icon: KeyRound, run: () => go(`/keys?key=${k.id}`) });
      }
    }
    for (const [, data] of qc.getQueriesData<Page<ConsoleWebhook>>({ queryKey: ["listEnvironmentWebhooks"] })) {
      for (const w of listOf(data)) {
        out.push({ id: `wh:${w.webhookId}`, group: "Webhooks", label: w.url, hint: w.status, icon: Webhook, run: () => go(`/webhooks?id=${w.webhookId}`) });
      }
    }
    return out;
  }, [open, c.projects, qc, go]);

  const filtered = React.useMemo(() => (query ? entries.filter((e) => matches(query, e.label, e.group, e.keywords, e.hint)) : entries.filter((e) => e.group !== "API keys" && e.group !== "Webhooks")).slice(0, 60), [entries, query]);

  React.useEffect(() => {
    // Reset the highlighted row whenever the result list changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setIndex(0);
  }, [query, open]);

  React.useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`[data-index="${index}"]`)?.scrollIntoView({ block: "nearest" });
  }, [index]);

  const groups: [string, (Entry & { i: number })[]][] = [];
  filtered.forEach((e, i) => {
    const g = groups.find(([name]) => name === e.group);
    if (g) g[1].push({ ...e, i });
    else groups.push([e.group, [{ ...e, i }]]);
  });

  return (
    <RDialog.Root
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) setQuery("");
      }}
    >
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-50 bg-black/40 data-[state=open]:animate-in data-[state=open]:fade-in-0" />
        <RDialog.Content className="fixed left-1/2 top-[12vh] z-50 w-[calc(100vw-2rem)] max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border border-border bg-popover text-popover-foreground shadow-2xl data-[state=open]:animate-in data-[state=open]:zoom-in-95">
          <RDialog.Title className="sr-only">Command menu</RDialog.Title>
          <RDialog.Description className="sr-only">Search pages, projects, keys and webhooks, or run an action.</RDialog.Description>
          <div className="flex items-center gap-2 border-b border-border px-3">
            <Search className="size-4 text-muted-foreground" />
            <input
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search pages, projects, keys, webhooks…"
              className="h-11 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
              role="combobox"
              aria-expanded="true"
              aria-controls="command-list"
              aria-activedescendant={filtered[index] ? `cmd-${filtered[index].id}` : undefined}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setIndex((i) => Math.min(filtered.length - 1, i + 1));
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setIndex((i) => Math.max(0, i - 1));
                } else if (e.key === "Enter") {
                  e.preventDefault();
                  filtered[index]?.run();
                  setQuery("");
                }
              }}
            />
            <Kbd>Esc</Kbd>
          </div>
          <div ref={listRef} id="command-list" role="listbox" className="max-h-[50vh] overflow-y-auto p-1.5">
            {filtered.length === 0 ? <p className="px-3 py-8 text-center text-[13px] text-muted-foreground">No results for “{query}”.</p> : null}
            {groups.map(([group, items]) => (
              <div key={group} role="group" aria-label={group} className="mb-1">
                <p className="px-2 pb-1 pt-2 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{group}</p>
                {items.map((e) => {
                  const Icon = e.icon;
                  return (
                    <div
                      key={e.id}
                      id={`cmd-${e.id}`}
                      data-index={e.i}
                      role="option"
                      aria-selected={e.i === index}
                      onMouseMove={() => setIndex(e.i)}
                      onClick={() => {
                        e.run();
                        setQuery("");
                      }}
                      className={cn("flex h-9 cursor-default items-center gap-2.5 rounded-md px-2 text-[13px]", e.i === index && "bg-muted")}
                    >
                      <Icon className="size-4 shrink-0 text-muted-foreground" />
                      <span className="min-w-0 flex-1 truncate">{e.label}</span>
                      {e.hint ? <span className="truncate font-mono text-[11px] text-muted-foreground">{e.hint}</span> : null}
                      {e.i === index ? <CornerDownLeft className="size-3.5 text-muted-foreground" /> : null}
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  );
}
