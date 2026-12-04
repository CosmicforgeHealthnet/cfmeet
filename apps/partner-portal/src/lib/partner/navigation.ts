/**
 * Partner Portal navigation (sidebar order = command-menu order). Pure module.
 */

export type NavItem = { href: string; label: string; icon: string; keywords?: string };

export const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Overview", icon: "overview", keywords: "home dashboard health" },
  { href: "/projects", label: "Projects", icon: "projects", keywords: "environments scopes limits" },
  { href: "/keys", label: "API keys", icon: "keys", keywords: "credentials secret rotate revoke" },
  { href: "/webhooks", label: "Webhooks", icon: "webhooks", keywords: "events deliveries endpoints" },
  { href: "/logs", label: "Logs", icon: "logs", keywords: "requests errors request log" },
  { href: "/usage", label: "Usage", icon: "usage", keywords: "metrics limits export" },
  { href: "/users", label: "Users", icon: "users", keywords: "end users test token" },
  { href: "/apps", label: "Apps", icon: "apps", keywords: "app registration oauth manifest" },
  { href: "/team", label: "Team", icon: "team", keywords: "members invitations roles" },
  { href: "/go-live", label: "Go live", icon: "golive", keywords: "production access review" },
  { href: "/settings", label: "Settings", icon: "settings", keywords: "workspace sso security websites push alerts" },
  { href: "/support", label: "Support", icon: "support", keywords: "tickets help status changelog" },
];

export const SECONDARY_ITEMS: NavItem[] = [
  { href: "/docs", label: "Docs", icon: "docs", keywords: "quickstart sdk curl" },
  { href: "/alerts", label: "Alerts", icon: "alerts", keywords: "fired alerts" },
  { href: "/account", label: "Account", icon: "account", keywords: "profile digest" },
  { href: "/account/security", label: "Security", icon: "security", keywords: "sessions mfa authenticator" },
];

/** The nav item a pathname belongs to (longest prefix wins; "/" only exactly). */
export function activeHref(pathname: string): string | null {
  const all = [...NAV_ITEMS, ...SECONDARY_ITEMS].map((i) => i.href).sort((a, b) => b.length - a.length);
  for (const href of all) {
    if (href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`)) return href;
  }
  return null;
}

/** Simple fuzzy match for the command menu: all query words appear in the haystack. */
export function matches(query: string, ...haystack: (string | null | undefined)[]): boolean {
  const text = haystack.filter(Boolean).join(" ").toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => text.includes(w));
}
