import Image from "next/image";

export function ComingSoon() {
  return (
    <main className="relative grid min-h-dvh place-items-center overflow-hidden px-6">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-72 bg-brand-gradient opacity-[0.08] blur-3xl" aria-hidden />
      <div className="relative max-w-md text-center">
        <Image src="/CFLogo.png" alt="" width={44} height={44} className="mx-auto rounded-lg" priority />
        <p className="mt-6 text-xs font-medium uppercase tracking-[0.18em] text-muted-foreground">CF Meet Partner Portal</p>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight">Coming soon</h1>
        <p className="mt-3 text-sm text-muted-foreground">
          Build video, messaging and calling into your product with CF Meet. API keys, webhooks, logs, usage and go-live will all live here.
        </p>
        <p className="mt-6 text-sm">
          <a className="text-primary hover:underline" href="https://cfmeet.com" rel="noopener">
            Back to cfmeet.com
          </a>
        </p>
      </div>
    </main>
  );
}
