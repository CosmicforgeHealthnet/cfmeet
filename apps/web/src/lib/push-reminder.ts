/**
 * When to ask this browser to turn on notifications (owner decision, 29 Nov 2026):
 * - Ask until push is on. "Not now" snoozes the reminder for 24 hours.
 * - Once push is on, never ask. If it is later turned off (subscription gone or permission
 *   revoked), reminders start again on the same 24-hour rhythm.
 * - "Don't show again" stops the reminder on this browser for good.
 * - Only for a signed-in person, and only while the browser is online.
 * Push is per browser, so this state lives in this browser's storage only.
 */

export const REMIND_EVERY_MS = 24 * 60 * 60 * 1000;
export const REMINDER_KEY = "cfmeet:push-reminder";

export type ReminderRecord = {
  /** When the reminder was last dismissed with "Not now" (epoch ms). */
  snoozedAt?: number;
  /** "Don't show again" was chosen on this browser. */
  never?: boolean;
};

export type PushFacts = {
  /** Someone is signed in on this page. */
  signedIn: boolean;
  /** The browser is online (navigator.onLine). */
  online: boolean;
  /** The browser can do Web Push (service worker, PushManager, Notification). */
  supported: boolean;
  /** The server offers Web Push. */
  available: boolean;
  /** This browser has a live subscription and permission is granted. */
  enabled: boolean;
  /** Notification.permission. */
  permission: NotificationPermission;
};

export type ReminderView =
  | { show: false }
  /** The browser may still ask for permission: one tap turns push on. */
  | { show: true; mode: "ask" }
  /** The browser blocked notifications for the site: only its own site settings can undo it. */
  | { show: true; mode: "blocked" };

export function reminderView(facts: PushFacts, record: ReminderRecord, now: number): ReminderView {
  if (!facts.signedIn || !facts.online) return { show: false };
  if (!facts.supported || !facts.available || facts.enabled || record.never) return { show: false };
  if (record.snoozedAt !== undefined && now - record.snoozedAt < REMIND_EVERY_MS) return { show: false };
  return { show: true, mode: facts.permission === "denied" ? "blocked" : "ask" };
}

export const snooze = (record: ReminderRecord, now: number): ReminderRecord => ({ ...record, snoozedAt: now });
export const neverAgain = (record: ReminderRecord): ReminderRecord => ({ ...record, never: true });

/** Reading a damaged or foreign value gives an empty record (the reminder shows). */
export function parseRecord(raw: string | null | undefined): ReminderRecord {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw) as unknown;
    if (!v || typeof v !== "object") return {};
    const o = v as Record<string, unknown>;
    return {
      ...(typeof o.snoozedAt === "number" && Number.isFinite(o.snoozedAt) ? { snoozedAt: o.snoozedAt } : {}),
      ...(o.never === true ? { never: true } : {}),
    };
  } catch {
    return {};
  }
}

export function loadRecord(): ReminderRecord {
  try { return parseRecord(window.localStorage.getItem(REMINDER_KEY)); } catch { return {}; }
}

export function saveRecord(record: ReminderRecord): void {
  try { window.localStorage.setItem(REMINDER_KEY, JSON.stringify(record)); } catch { /* not kept: asks again next visit */ }
}
