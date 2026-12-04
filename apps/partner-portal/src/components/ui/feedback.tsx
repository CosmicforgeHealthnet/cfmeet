"use client";

import { AlertTriangle, Check, CheckCircle2, Copy, Eye, EyeOff, Info, KeyRound, RefreshCw, XCircle } from "lucide-react";
import * as React from "react";

import { describeError, type OneTimeSecret } from "@/lib/partner/presentation";

import { Dialog } from "./overlays";
import { Button, Checkbox, cn, Mono, Skeleton } from "./primitives";

// ----------------------------------------------------------------------------- toasts

type Toast = { id: number; tone: "ok" | "bad" | "info"; title: string; detail?: string; requestId?: string | null };
const ToastContext = React.createContext<{ push: (t: Omit<Toast, "id">) => void } | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = React.useState<Toast[]>([]);
  const push = React.useCallback((t: Omit<Toast, "id">) => {
    const id = Date.now() + Math.random();
    setToasts((all) => [...all.slice(-3), { ...t, id }]);
    setTimeout(() => setToasts((all) => all.filter((x) => x.id !== id)), t.tone === "bad" ? 9000 : 4500);
  }, []);
  const value = React.useMemo(() => ({ push }), [push]);
  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2" role="region" aria-label="Notifications" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="pointer-events-auto flex gap-2.5 rounded-lg border border-border bg-popover p-3 text-[13px] shadow-lg animate-in slide-in-from-bottom-2 fade-in-0">
            {t.tone === "ok" ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" /> : t.tone === "bad" ? <XCircle className="mt-0.5 size-4 shrink-0 text-destructive" /> : <Info className="mt-0.5 size-4 shrink-0 text-info" />}
            <div className="min-w-0">
              <p className="font-medium">{t.title}</p>
              {t.detail ? <p className="mt-0.5 text-muted-foreground">{t.detail}</p> : null}
              {t.requestId ? <p className="mt-1 font-mono text-[11px] text-muted-foreground">Request {t.requestId}</p> : null}
            </div>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = React.useContext(ToastContext);
  return React.useMemo(
    () => ({
      ok: (title: string, detail?: string) => ctx?.push({ tone: "ok", title, detail }),
      info: (title: string, detail?: string) => ctx?.push({ tone: "info", title, detail }),
      error: (error: unknown) => {
        const v = describeError(error);
        ctx?.push({ tone: "bad", title: v.title, detail: v.detail, requestId: v.requestId });
      },
    }),
    [ctx],
  );
}

// ----------------------------------------------------------------------------- states

export function EmptyState({ icon: Icon = Info, title, children, action, className }: { icon?: React.ComponentType<{ className?: string }>; title: string; children?: React.ReactNode; action?: React.ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-col items-center justify-center px-6 py-12 text-center", className)}>
      <div className="mb-3 grid size-10 place-items-center rounded-lg border border-border bg-muted/60">
        <Icon className="size-5 text-muted-foreground" />
      </div>
      <p className="text-sm font-medium">{title}</p>
      {children ? <div className="mt-1 max-w-sm text-[13px] text-muted-foreground">{children}</div> : null}
      {action ? <div className="mt-4 flex gap-2">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ error, onRetry, className, compact }: { error: unknown; onRetry?: () => void; className?: string; compact?: boolean }) {
  const view = describeError(error);
  return (
    <div role="alert" className={cn("flex items-start gap-3 rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-[13px]", !compact && "m-4", className)}>
      <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{view.title}</p>
        {view.detail ? <p className="mt-0.5 text-muted-foreground">{view.detail}</p> : null}
        {view.requestId ? (
          <p className="mt-1 flex items-center gap-1 text-[11px] text-muted-foreground">
            Request ID <Mono className="text-[11px]">{view.requestId}</Mono> <CopyButton value={view.requestId} label="Copy request ID" small />
          </p>
        ) : null}
      </div>
      {onRetry && (view.action === "retry" || view.action === "reload") ? (
        <Button size="sm" onClick={onRetry}>
          <RefreshCw /> Retry
        </Button>
      ) : null}
      {view.action === "signin" ? (
        <Button size="sm" asChild>
          <a href="/sign-in">Sign in</a>
        </Button>
      ) : null}
    </div>
  );
}

export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div className="divide-y divide-border" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="flex items-center gap-4 px-4 py-3">
          {Array.from({ length: cols }).map((__, c) => (
            <Skeleton key={c} className={cn("h-3.5", c === 0 ? "w-40" : "flex-1")} />
          ))}
        </div>
      ))}
    </div>
  );
}

// ----------------------------------------------------------------------------- copy

export async function copyText(value: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}

export function CopyButton({ value, label = "Copy", small, className }: { value: string; label?: string; small?: boolean; className?: string }) {
  const [done, setDone] = React.useState(false);
  return (
    <Button
      type="button"
      variant="ghost"
      size={small ? "iconSm" : "icon"}
      className={cn(small && "size-5 [&_svg]:size-3", className)}
      aria-label={label}
      title={label}
      onClick={async (e) => {
        e.stopPropagation();
        if (await copyText(value)) {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        }
      }}
    >
      {done ? <Check className="text-success" /> : <Copy />}
    </Button>
  );
}

export function CopyField({ value, secret, label, className }: { value: string; secret?: boolean; label?: string; className?: string }) {
  const [shown, setShown] = React.useState(!secret);
  return (
    <div className={cn("flex items-center gap-1 rounded-md border border-border bg-muted/50 py-1 pl-2.5 pr-1", className)}>
      <code className="min-w-0 flex-1 truncate font-mono text-[12px]" aria-label={label}>
        {shown ? value : "•".repeat(Math.min(32, value.length))}
      </code>
      {secret ? (
        <Button variant="ghost" size="iconSm" onClick={() => setShown((s) => !s)} aria-label={shown ? "Hide" : "Show"}>
          {shown ? <EyeOff /> : <Eye />}
        </Button>
      ) : null}
      <CopyButton value={value} label={label ? `Copy ${label}` : "Copy"} />
    </div>
  );
}

/**
 * One-time secret dialog: the value is shown once, kept only in component state, and
 * dropped when the dialog closes. Closing requires confirming it was saved.
 */
export function SecretOnceDialog({
  open,
  onClose,
  title,
  secret,
  label,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  secret: OneTimeSecret | null;
  label: string;
  children?: React.ReactNode;
}) {
  const [saved, setSaved] = React.useState(false);
  const close = () => {
    setSaved(false);
    onClose();
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => (!o && saved ? close() : undefined)}
      title={title}
      dismissible={false}
      footer={
        <Button variant="primary" disabled={!saved && secret?.kind === "secret"} onClick={close}>
          Done
        </Button>
      }
    >
      {secret?.kind === "secret" ? (
        <div className="grid gap-3">
          <div className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 p-3 text-[13px]">
            <KeyRound className="mt-0.5 size-4 shrink-0 text-warning" />
            <p>
              Copy this {label} now and store it in your secret manager. <strong>You won&apos;t see it again.</strong>
            </p>
          </div>
          <CopyField value={secret.value} label={label} />
          {children}
          <label className="flex items-center gap-2 text-[13px]">
            <Checkbox checked={saved} onCheckedChange={(v) => setSaved(v === true)} />I have stored the {label} somewhere safe
          </label>
        </div>
      ) : (
        <p className="text-[13px] text-muted-foreground">This request was already completed, so the {label} is not shown again. If you didn&apos;t save it, rotate it to get a new one.</p>
      )}
    </Dialog>
  );
}
