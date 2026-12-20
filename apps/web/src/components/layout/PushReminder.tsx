"use client";

import { useCallback, useEffect, useState } from "react";
import { BellRing } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useCalling } from "@/context/CallingContext";
import { MessagingEngine } from "@/lib/messaging/engine";
import { enableWebPush, webPushAvailable, webPushEnabled, webPushSupported } from "@/lib/messaging/web-push";
import { loadRecord, neverAgain, reminderView, saveRecord, snooze, type ReminderView } from "@/lib/push-reminder";

/** How often an open page re-checks (push turned off elsewhere, a snooze running out). */
const RECHECK_MS = 10 * 60 * 1000;

/**
 * App-wide "Turn on notifications" pop-up: shown until this browser gets push, again every
 * 24 hours after "Not now", again if push is turned off later, never after "Don't show again".
 */
export function PushReminder({ signedIn }: { signedIn: boolean }) {
  const calling = useCalling();
  const [view, setView] = useState<ReminderView>({ show: false });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const check = useCallback(async () => {
    // Never for a signed-out page or an offline browser (turning push on needs the network).
    if (!signedIn || !navigator.onLine || !webPushSupported()) { setView({ show: false }); return; }
    const record = loadRecord();
    if (record.never) { setView({ show: false }); return; }
    const [available, enabled] = await Promise.all([
      webPushAvailable().catch(() => false),
      webPushEnabled().catch(() => false),
    ]);
    setView(reminderView({ signedIn, online: navigator.onLine, supported: true, available, enabled, permission: Notification.permission },
      record, Date.now()));
  }, [signedIn]);

  useEffect(() => {
    // A short delay so the pop-up never lands on top of the page's first paint.
    const first = window.setTimeout(() => void check(), 4000);
    const timer = window.setInterval(() => void check(), RECHECK_MS);
    const onVisible = () => { if (document.visibilityState === "visible") void check(); };
    const onOnline = () => void check();
    const onOffline = () => setView({ show: false });
    document.addEventListener("visibilitychange", onVisible);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      window.clearTimeout(first); window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
      window.removeEventListener("online", onOnline); window.removeEventListener("offline", onOffline);
    };
  }, [check]);

  // A modal locks pointer and keyboard input outside it, including the call controls.
  const callInProgress = calling?.placing || calling?.media || calling?.device.invitations.some((offer) => offer.actionable);
  if (!view.show || callInProgress) return null;

  const later = () => { saveRecord(snooze(loadRecord(), Date.now())); setError(null); setView({ show: false }); };
  const never = () => { saveRecord(neverAgain(loadRecord())); setError(null); setView({ show: false }); };
  const turnOn = async () => {
    setBusy(true);
    setError(null);
    try {
      await enableWebPush(MessagingEngine.active?.getSnapshot().deviceId ?? null);
      setView({ show: false });
    } catch (e) {
      if (Notification.permission === "denied") setView({ show: true, mode: "blocked" });
      else setError(e instanceof Error ? e.message : "That didn't work. Try again.");
    } finally {
      setBusy(false);
    }
  };

  const blocked = view.mode === "blocked";
  return (
    <Dialog open onOpenChange={(open) => { if (!open) later(); }}>
      <DialogContent showCloseButton={false} className="sm:max-w-md" data-testid="push-reminder">
        <DialogHeader>
          <div className="mx-auto mb-2 flex size-12 items-center justify-center rounded-full bg-primary/10 sm:mx-0">
            <BellRing className="size-6 text-primary" />
          </div>
          <DialogTitle>{blocked ? "Notifications are blocked" : "Turn on notifications"}</DialogTitle>
          <DialogDescription>
            {blocked
              ? "Your browser is blocking CF Meet's notifications, so you'll miss calls and messages when CF Meet isn't open. Open this site's settings in your browser (the icon next to the address), allow Notifications, then come back."
              : "Know when someone calls or messages you, even when CF Meet isn't open. Alerts never show the message text."}
          </DialogDescription>
        </DialogHeader>
        {error ? <p role="alert" className="text-sm text-destructive">{error}</p> : null}
        <DialogFooter className="flex-col gap-2 sm:flex-col">
          {blocked
            ? <Button onClick={() => void check()} data-testid="push-reminder-recheck">I&apos;ve allowed them</Button>
            : <Button onClick={() => void turnOn()} disabled={busy} data-testid="push-reminder-enable">{busy ? "Turning on…" : "Turn on notifications"}</Button>}
          <Button variant="ghost" onClick={later} data-testid="push-reminder-later">Not now</Button>
          <button type="button" onClick={never} className="text-xs text-muted-foreground underline-offset-2 hover:underline" data-testid="push-reminder-never">
            Don&apos;t show again
          </button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
