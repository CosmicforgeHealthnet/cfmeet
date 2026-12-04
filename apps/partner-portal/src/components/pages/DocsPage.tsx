"use client";

import { BookOpen, ExternalLink, KeyRound } from "lucide-react";
import Link from "next/link";
import * as React from "react";

import { CopyButton } from "@/components/ui/feedback";
import { EnvBadge, Page, PageHeader, Tabs } from "@/components/ui/page";
import { Button, Card, CardHeader, Mono } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { useUrlState } from "@/lib/hooks";
import { apiBase } from "@/lib/partner/config";
import { PUBLIC_DOCUMENTS } from "@/lib/partner/operations";

const base = apiBase();
const API = base.ok ? base.baseUrl : "https://api.cfmeet.com";

/**
 * Copy-paste quickstarts that mint a user token from your server. They use the selected
 * environment's ID and key prefix only: the full key is never shown here (it was shown
 * once when created) — the snippets read it from an environment variable.
 */
export function DocsPage() {
  const c = useConsole();
  const url = useUrlState();
  const lang = url.get("lang") ?? "ts";
  const env = c.environment;
  const prefix = env?.kind === "PRODUCTION" ? "cfmk_live_" : env?.kind === "TEST" ? "cfmk_test_" : "cfmk_sbx_";
  const envLine = env ? `${env.displayName} (${env.id})` : "your environment";

  const snippets: Record<string, { label: string; install: string; code: string }> = {
    ts: {
      label: "TypeScript",
      install: "npm install @cfmeet/platform-sdk",
      code: `// Server only. Key for ${envLine}: ${prefix}…
import { CfMeetClient } from "@cfmeet/platform-sdk";

const cfmeet = new CfMeetClient({
  baseUrl: "${API}",
  auth: { type: "platformCredential", credential: process.env.CFMEET_API_KEY! },
});

// Create (or update) your user in CF Meet and mint a 1-hour user token for their device.
const { user, token, expiresAt } = await cfmeet.users.upsertWithToken({
  externalId: "user-123",          // your own user ID
  displayName: "Ada Lovelace",
  grants: { msg: ["read", "send"], call: ["receive"] },
  ttlSeconds: 3600,
});
console.log(user.id, expiresAt);   // send \`token\` to the signed-in device only`,
    },
    dart: {
      label: "Dart",
      install: "dart pub add cfmeet_platform_sdk",
      code: `// Server only. Key for ${envLine}: ${prefix}…
import 'dart:io';
import 'package:cfmeet_platform_sdk/cfmeet_platform_sdk.dart';

Future<void> main() async {
  final cfmeet = CfMeetClient(
    baseUrl: '${API}',
    auth: CfMeetAuth.platformCredential(Platform.environment['CFMEET_API_KEY']!),
  );
  try {
    final issued = await cfmeet.users.upsertWithToken(
      externalId: 'user-123',
      displayName: 'Ada Lovelace',
      grants: const UserTokenGrants(msg: ['read', 'send'], call: ['receive']),
      ttlSeconds: 3600,
    );
    stdout.writeln('token expires \${issued.expiresAt}');
  } finally {
    cfmeet.close();
  }
}`,
    },
    curl: {
      label: "curl",
      install: `export CFMEET_API_KEY=${prefix}…   # the key you saved when creating it`,
      code: `# ${envLine}
curl -sS -X POST "${API}/v1/users/tokens" \\
  -H "Authorization: Bearer $CFMEET_API_KEY" \\
  -H "Content-Type: application/json" \\
  -H "Idempotency-Key: $(uuidgen)" \\
  -d '{
    "externalId": "user-123",
    "displayName": "Ada Lovelace",
    "grants": { "msg": ["read", "send"], "call": ["receive"] },
    "ttlSeconds": 3600
  }'`,
    },
  };
  const s = snippets[lang] ?? snippets.ts;

  return (
    <Page>
      <PageHeader
        title="Docs & quickstart"
        meta={<EnvBadge env={env} />}
        description="Make your first call in a minute. Keys stay on your server; devices get short-lived user tokens."
        actions={
          <>
            <Button asChild>
              <a href={`${API}${PUBLIC_DOCUMENTS.docs}`} target="_blank" rel="noopener noreferrer">
                <BookOpen /> API reference <ExternalLink />
              </a>
            </Button>
            <Button asChild>
              <a href={`${API}${PUBLIC_DOCUMENTS.openapi}`} target="_blank" rel="noopener noreferrer">
                openapi.json <ExternalLink />
              </a>
            </Button>
          </>
        }
      />
      <ol className="mb-5 grid gap-3 sm:grid-cols-3">
        {[
          ["1", "Create an API key", "In this environment, under API keys.", "/keys?create=1"],
          ["2", "Mint a user token", "Run the snippet below on your server.", null],
          ["3", "Watch it arrive", "Your request appears in Logs within seconds.", "/logs"],
        ].map(([n, title, body, href]) => (
          <li key={n} className="rounded-lg border border-border bg-card p-4">
            <p className="text-xs font-medium text-muted-foreground">Step {n}</p>
            <p className="mt-1 text-[13px] font-medium">{href ? <Link className="hover:text-primary" href={href}>{title}</Link> : title}</p>
            <p className="mt-0.5 text-xs text-muted-foreground">{body}</p>
          </li>
        ))}
      </ol>
      <Card className="mb-4">
        <CardHeader title="Quickstart" description={env ? <>Environment <Mono>{env.id}</Mono> · keys start with <Mono>{prefix}</Mono></> : "Select a project to fill in your environment."} />
        <div className="p-4">
          <Tabs tabs={Object.entries(snippets).map(([value, v]) => ({ value, label: v.label }))} value={lang} onChange={(v) => url.set({ lang: v })} />
          <CodeBlock code={s.install} label="Copy install command" />
          <CodeBlock code={s.code} label="Copy code" className="mt-3" />
          <p className="mt-3 flex items-center gap-1.5 text-xs text-muted-foreground">
            <KeyRound className="size-3.5" /> Never ship a {prefix}… key in a browser or mobile app. CF Meet SDKs refuse it there.
          </p>
        </div>
      </Card>
      <Card>
        <CardHeader title="Verify webhook signatures" description="Every delivery is signed with your endpoint's signing secret." />
        <div className="p-4">
          <CodeBlock
            label="Copy webhook verification"
            code={`import { CfMeetWebhookSignatureError, constructEvent } from "@cfmeet/platform-sdk";

// Express: verify against the RAW body, not parsed JSON.
app.post("/cfmeet/webhooks", express.raw({ type: "application/json" }), async (req, res) => {
  try {
    const event = await constructEvent({ secret: process.env.CFMEET_WEBHOOK_SECRET!, headers: req.headers, rawBody: req.body });
    // de-duplicate on event.eventId, then handle event.type …
    res.sendStatus(204);
  } catch (e) {
    if (e instanceof CfMeetWebhookSignatureError) return res.sendStatus(400);
    throw e;
  }
});`}
          />
          <p className="mt-2 text-xs text-muted-foreground">
            See the full receiver in the SDK examples and the <a className="text-primary hover:underline" href={`${API}${PUBLIC_DOCUMENTS.docs}`} target="_blank" rel="noopener noreferrer">API reference</a>.
          </p>
        </div>
      </Card>
    </Page>
  );
}

function CodeBlock({ code, label, className }: { code: string; label: string; className?: string }) {
  return (
    <div className={`relative rounded-md border border-border bg-muted/50 ${className ?? ""}`}>
      <CopyButton value={code} label={label} className="absolute right-1.5 top-1.5" />
      <pre className="overflow-x-auto p-3 pr-12 font-mono text-[12px] leading-relaxed">
        <code>{code}</code>
      </pre>
    </div>
  );
}
