/**
 * UI preferences kept in localStorage: the selected workspace / project / environment
 * mode IDs and nothing else. The only file allowed to touch Web Storage (enforced by
 * tests/token-never-persisted.test.mjs); it refuses anything that looks like a token,
 * key or secret.
 *
 * Pure module.
 */

const KEYS = ["workspace", "project", "mode"] as const;
export type PreferenceKey = (typeof KEYS)[number];

const PREFIX = "cfpp.pref.";
const SAFE = /^[A-Za-z0-9_-]{1,64}$/;
const SECRET_LIKE = /^(cfps|cfpr|cfpsu|cfpmf|cfmk|cfinv|cfcs|cfut|whsec)_/i;

type StorageLike = { getItem(k: string): string | null; setItem(k: string, v: string): void; removeItem(k: string): void };

function storage(): StorageLike | null {
  try {
    return (globalThis as { localStorage?: StorageLike }).localStorage ?? null;
  } catch {
    return null;
  }
}

export function isStorableValue(value: string): boolean {
  return SAFE.test(value) && !SECRET_LIKE.test(value);
}

export function readPreference(key: PreferenceKey, store: StorageLike | null = storage()): string | null {
  if (!KEYS.includes(key)) return null;
  try {
    const v = store?.getItem(PREFIX + key) ?? null;
    return v && isStorableValue(v) ? v : null;
  } catch {
    return null;
  }
}

export function writePreference(key: PreferenceKey, value: string | null, store: StorageLike | null = storage()): void {
  if (!KEYS.includes(key)) throw new Error(`unknown preference ${key}`);
  try {
    if (value == null) store?.removeItem(PREFIX + key);
    else if (isStorableValue(value)) store?.setItem(PREFIX + key, value);
    else throw new Error("refusing to store a token-like or invalid value");
  } catch (e) {
    if (e instanceof Error && e.message.startsWith("refusing")) throw e;
  }
}
