import Link from "next/link";

export default function NotFound() {
  return (
    <main className="grid min-h-[70dvh] place-items-center px-6 text-center">
      <div>
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-muted-foreground">404</p>
        <h1 className="mt-2 text-xl font-semibold">This page doesn&apos;t exist</h1>
        <p className="mt-2 text-sm text-muted-foreground">Check the address, or use Ctrl K to jump anywhere.</p>
        <Link href="/" className="mt-5 inline-block text-sm text-primary hover:underline">
          Back to the overview
        </Link>
      </div>
    </main>
  );
}
