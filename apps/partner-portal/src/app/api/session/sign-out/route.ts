import { apiBase, isPortalEnabled } from "@/lib/partner/config";
import { handleSignOut } from "@/lib/partner/session-handlers";

export const dynamic = "force-dynamic";

function env() {
  const base = apiBase();
  return { apiBaseUrl: base.ok ? base.baseUrl : null, enabled: isPortalEnabled() };
}

export function POST(request: Request) {
  return handleSignOut(request, env());
}
