"use client";

import { OTPInput, type SlotProps } from "input-otp";
import { ArrowLeft, ArrowRight, KeyRound, Mail, ShieldCheck } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import * as React from "react";

import { CopyField, ErrorState } from "@/components/ui/feedback";
import { Button, Checkbox, Field, Input, Select, Textarea, cn } from "@/components/ui/primitives";
import { PartnerApiError } from "@/lib/partner/client";
import { safeNext } from "@/lib/partner/fragment";
import type { EmailChallenge, SignInResult, SignUpResult } from "@/lib/partner/types";
import { partnerClient, useSession } from "@/lib/session";

import { COUNTRIES } from "./countries";

type Step =
  | { kind: "email" }
  | { kind: "code"; email: string; challenge: EmailChallenge }
  | { kind: "mfa"; mfaToken: string }
  | { kind: "profile"; email: string; signUpToken: string }
  | { kind: "starter"; result: SignUpResult };

export function AuthShell({ children, footer }: { children: React.ReactNode; footer?: React.ReactNode }) {
  return (
    <main className="relative flex min-h-dvh flex-col items-center justify-center px-4 py-10">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-64 bg-brand-gradient opacity-[0.07] blur-3xl" aria-hidden />
      <div className="relative w-full max-w-[400px]">
        <div className="mb-6 flex items-center justify-center gap-2">
          <Image src="/CFLogo.png" alt="" width={28} height={28} className="rounded-md" priority />
          <span className="text-sm font-semibold tracking-tight">
            CF Meet <span className="font-normal text-muted-foreground">Partner Portal</span>
          </span>
        </div>
        <div className="rounded-xl border border-border bg-card p-6 shadow-sm">{children}</div>
        {footer ? <div className="mt-4 text-center text-xs text-muted-foreground">{footer}</div> : null}
      </div>
    </main>
  );
}

export function AuthFlow({ initial, onSignedIn, heading }: { initial?: SignInResult | null; onSignedIn?: () => void; heading?: string }) {
  const router = useRouter();
  const params = useSearchParams();
  const next = safeNext(params.get("next"));
  const session = useSession();
  const [step, setStep] = React.useState<Step>({ kind: "email" });
  const handled = React.useRef(false);

  const onResult = React.useCallback(
    async (result: SignInResult, email: string) => {
      if (result.outcome === "SIGNED_IN") {
        await session.establish(result.session, result.account);
        if (onSignedIn) onSignedIn();
        else router.replace(next);
      } else if (result.outcome === "PROFILE_REQUIRED") {
        setStep({ kind: "profile", email: result.email || email, signUpToken: result.signUpToken });
      } else {
        setStep({ kind: "mfa", mfaToken: result.mfaToken });
      }
    },
    [session, router, next, onSignedIn],
  );

  React.useEffect(() => {
    if (initial && !handled.current) {
      handled.current = true;
      void onResult(initial, "");
    }
  }, [initial, onResult]);

  React.useEffect(() => {
    // Already signed in (e.g. a second tab): go straight to the console.
    if (session.status === "signedIn" && step.kind === "email" && !initial && !onSignedIn) router.replace(next);
  }, [session.status, step.kind, router, next, initial, onSignedIn]);

  return (
    <AuthShell
      footer={
        step.kind === "email" ? (
          <>
            By continuing you agree to the{" "}
            <a className="underline hover:text-foreground" href="https://cfmeet.com/terms" rel="noopener" target="_blank">
              CF Meet Partner Terms
            </a>
            . No CF Meet account needed.
          </>
        ) : null
      }
    >
      {step.kind === "email" ? <EmailStep heading={heading} onChallenge={(email, challenge) => setStep({ kind: "code", email, challenge })} /> : null}
      {step.kind === "code" ? <CodeStep email={step.email} challenge={step.challenge} onBack={() => setStep({ kind: "email" })} onResult={(r) => onResult(r, step.email)} onResend={(challenge) => setStep({ ...step, challenge })} /> : null}
      {step.kind === "mfa" ? <MfaStep mfaToken={step.mfaToken} onResult={(r) => onResult(r, "")} onBack={() => setStep({ kind: "email" })} /> : null}
      {step.kind === "profile" ? (
        <ProfileStep
          email={step.email}
          signUpToken={step.signUpToken}
          onDone={async (result) => {
            await session.establish(result.session, result.account);
            setStep({ kind: "starter", result });
          }}
          onRestart={() => setStep({ kind: "email" })}
        />
      ) : null}
      {step.kind === "starter" ? <StarterStep result={step.result} onContinue={() => (onSignedIn ? onSignedIn() : router.replace("/?welcome=1"))} /> : null}
    </AuthShell>
  );
}

function EmailStep({ onChallenge, heading }: { onChallenge: (email: string, c: EmailChallenge) => void; heading?: string }) {
  const [email, setEmail] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<unknown>(null);
  const valid = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim()) && email.trim().length <= 254;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!valid) return;
    const value = email.trim().toLowerCase();
    setBusy(true);
    setError(null);
    try {
      // Enterprise sign-in first: a verified domain with SSO answers an authorization URL.
      try {
        const sso = await partnerClient.call<{ authorizationUrl: string }>({ operation: "partnerStartSso", body: { email: value } });
        const url = new URL(sso.authorizationUrl);
        if (url.protocol === "https:") {
          window.location.assign(url.toString());
          return;
        }
      } catch (err) {
        // 404 SSO_NOT_CONFIGURED (or any other answer): continue with an email code.
        // Unreachable gateway: the email code would fail too, so show that.
        if (err instanceof PartnerApiError && err.kind === "network") throw err;
      }
      const challenge = await partnerClient.call<EmailChallenge>({ operation: "partnerRequestEmailCode", body: { email: value } });
      onChallenge(value, challenge);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight">{heading ?? "Sign in or create an account"}</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">We&apos;ll email you a 6-digit code. New here? You&apos;ll set up your workspace next.</p>
      </div>
      <Field label="Work email" htmlFor="email">
        <Input id="email" type="email" inputMode="email" autoComplete="email" autoFocus value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" className="h-10" />
      </Field>
      {error ? <ErrorState error={error} compact /> : null}
      <Button variant="primary" size="lg" type="submit" loading={busy} disabled={!valid}>
        Continue with email <ArrowRight />
      </Button>
    </form>
  );
}

function useCountdown(until: string | null): number {
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  if (!until) return 0;
  const at = Date.parse(until);
  return Number.isNaN(at) ? 0 : Math.max(0, Math.ceil((at - now) / 1000));
}

function Slot(props: SlotProps) {
  return (
    <div className={cn("relative grid h-11 w-10 place-items-center rounded-md border border-input bg-card font-mono text-lg tabular shadow-xs transition-colors sm:w-11", props.isActive && "border-primary ring-2 ring-primary/30")}>
      {props.char ?? <span className="text-muted-foreground/40">·</span>}
      {props.hasFakeCaret ? <span className="absolute h-5 w-px animate-pulse bg-foreground" /> : null}
    </div>
  );
}

export function CodeInput({ length, value, onChange, onComplete, disabled, label }: { length: number; value: string; onChange: (v: string) => void; onComplete?: (v: string) => void; disabled?: boolean; label: string }) {
  return (
    <OTPInput
      maxLength={length}
      value={value}
      onChange={(v) => onChange(v.replace(/\D/g, ""))}
      onComplete={onComplete}
      disabled={disabled}
      autoFocus
      inputMode="numeric"
      pattern="^[0-9]*$"
      autoComplete="one-time-code"
      aria-label={label}
      pasteTransformer={(text) => text.replace(/\D/g, "").slice(0, length)}
      containerClassName="flex items-center justify-center gap-1.5 sm:gap-2"
      render={({ slots }) => (
        <>
          {slots.map((slot, i) => (
            <React.Fragment key={i}>
              {i === Math.floor(length / 2) ? <span className="mx-0.5 text-muted-foreground" aria-hidden>–</span> : null}
              <Slot {...slot} />
            </React.Fragment>
          ))}
        </>
      )}
    />
  );
}

function CodeStep({ email, challenge, onBack, onResult, onResend }: { email: string; challenge: EmailChallenge; onBack: () => void; onResult: (r: SignInResult) => Promise<void>; onResend: (c: EmailChallenge) => void }) {
  const [code, setCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<unknown>(null);
  const [resending, setResending] = React.useState(false);
  const wait = useCountdown(challenge.resendAfter);
  const length = challenge.codeLength || 6;

  async function verify(value: string) {
    if (value.length !== length || busy) return;
    setBusy(true);
    setError(null);
    try {
      const result = await partnerClient.call<SignInResult>({ operation: "partnerVerifyEmailCode", body: { challengeId: challenge.challengeId, code: value } });
      await onResult(result);
    } catch (err) {
      setError(err);
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  async function resend() {
    setResending(true);
    setError(null);
    try {
      onResend(await partnerClient.call<EmailChallenge>({ operation: "partnerRequestEmailCode", body: { email } }));
      setCode("");
    } catch (err) {
      setError(err);
    } finally {
      setResending(false);
    }
  }

  return (
    <form
      className="grid gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        void verify(code);
      }}
    >
      <div>
        <div className="mb-3 grid size-9 place-items-center rounded-lg bg-primary/10">
          <Mail className="size-4 text-primary" />
        </div>
        <h1 className="text-lg font-semibold tracking-tight">Check your email</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          Enter the {length}-digit code we sent to <span className="font-medium text-foreground">{email}</span>. It expires in 10 minutes.
        </p>
      </div>
      <CodeInput length={length} value={code} onChange={setCode} onComplete={verify} disabled={busy} label="Sign-in code" />
      {error ? <ErrorState error={error} compact /> : null}
      <Button variant="primary" size="lg" type="submit" loading={busy} disabled={code.length !== length}>
        Verify
      </Button>
      <div className="flex items-center justify-between text-[13px]">
        <Button type="button" variant="link" size="sm" onClick={onBack} className="text-muted-foreground">
          <ArrowLeft /> Use another email
        </Button>
        <Button type="button" variant="link" size="sm" onClick={resend} disabled={wait > 0 || resending} aria-live="polite">
          {wait > 0 ? `Resend in ${wait}s` : resending ? "Sending…" : "Resend code"}
        </Button>
      </div>
    </form>
  );
}

function MfaStep({ mfaToken, onResult, onBack }: { mfaToken: string; onResult: (r: SignInResult) => Promise<void>; onBack: () => void }) {
  const [code, setCode] = React.useState("");
  const [recovery, setRecovery] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<unknown>(null);

  async function verify(value: string) {
    if (busy || !value) return;
    setBusy(true);
    setError(null);
    try {
      await onResult(await partnerClient.call<SignInResult>({ operation: "partnerVerifyMfa", body: { mfaToken, code: value.trim() } }));
    } catch (err) {
      setError(err);
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="grid gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        void verify(code);
      }}
    >
      <div>
        <div className="mb-3 grid size-9 place-items-center rounded-lg bg-primary/10">
          <ShieldCheck className="size-4 text-primary" />
        </div>
        <h1 className="text-lg font-semibold tracking-tight">Two-step verification</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">{recovery ? "Enter one of your recovery codes." : "Enter the 6-digit code from your authenticator app."}</p>
      </div>
      {recovery ? (
        <Input value={code} onChange={(e) => setCode(e.target.value)} autoFocus autoComplete="one-time-code" className="h-10 font-mono" aria-label="Recovery code" />
      ) : (
        <CodeInput length={6} value={code} onChange={setCode} onComplete={verify} disabled={busy} label="Authenticator code" />
      )}
      {error ? <ErrorState error={error} compact /> : null}
      <Button variant="primary" size="lg" type="submit" loading={busy} disabled={recovery ? !code.trim() : code.length !== 6}>
        Verify
      </Button>
      <div className="flex items-center justify-between">
        <Button type="button" variant="link" size="sm" onClick={onBack} className="text-muted-foreground">
          <ArrowLeft /> Start over
        </Button>
        <Button
          type="button"
          variant="link"
          size="sm"
          onClick={() => {
            setRecovery((r) => !r);
            setCode("");
          }}
        >
          {recovery ? "Use authenticator code" : "Use a recovery code"}
        </Button>
      </div>
    </form>
  );
}

function ProfileStep({ email, signUpToken, onDone, onRestart }: { email: string; signUpToken: string; onDone: (r: SignUpResult) => Promise<void>; onRestart: () => void }) {
  const [form, setForm] = React.useState({ displayName: "", companyName: "", country: "", website: "", useCase: "", acceptTerms: false });
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<unknown>(null);
  const websiteError = form.website && !/^https:\/\/[^\s]+$/.test(form.website) ? "Use a full https:// address." : null;
  const valid = form.displayName.trim() && form.companyName.trim() && form.acceptTerms && !websiteError;
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!valid) return;
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, unknown> = { signUpToken, displayName: form.displayName.trim(), companyName: form.companyName.trim(), acceptTerms: true };
      if (form.country) body.country = form.country;
      if (form.website.trim()) body.website = form.website.trim();
      if (form.useCase.trim()) body.useCase = form.useCase.trim();
      await onDone(await partnerClient.call<SignUpResult>({ operation: "partnerSignUp", body }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const expired = error instanceof PartnerApiError && (error.code === "SIGN_UP_TOKEN_EXPIRED" || error.code === "ACCOUNT_EXISTS");

  return (
    <form onSubmit={submit} className="grid gap-3.5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight">Set up your partner account</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          Signing up as <span className="font-medium text-foreground">{email}</span>. We&apos;ll create a workspace, a first project and a Sandbox key for you.
        </p>
      </div>
      <Field label="Your name" htmlFor="displayName">
        <Input id="displayName" autoComplete="name" value={form.displayName} onChange={set("displayName")} maxLength={80} autoFocus required />
      </Field>
      <Field label="Company" htmlFor="companyName">
        <Input id="companyName" autoComplete="organization" value={form.companyName} onChange={set("companyName")} maxLength={120} required />
      </Field>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Country (optional)" htmlFor="country">
          <Select id="country" value={form.country} onChange={set("country")} autoComplete="country">
            <option value="">—</option>
            {COUNTRIES.map(([code, name]) => (
              <option key={code} value={code}>
                {name}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Website (optional)" htmlFor="website" error={websiteError}>
          <Input id="website" type="url" inputMode="url" value={form.website} onChange={set("website")} maxLength={200} placeholder="https://" aria-invalid={Boolean(websiteError)} />
        </Field>
      </div>
      <Field label="What are you building? (optional)" htmlFor="useCase">
        <Textarea id="useCase" value={form.useCase} onChange={set("useCase")} maxLength={500} rows={2} placeholder="Telehealth video visits" />
      </Field>
      <label className="flex items-start gap-2 text-[13px]">
        <Checkbox className="mt-0.5" checked={form.acceptTerms} onCheckedChange={(v) => setForm((f) => ({ ...f, acceptTerms: v === true }))} aria-required />
        <span>
          I accept the{" "}
          <a href="https://cfmeet.com/terms" target="_blank" rel="noopener" className="text-primary underline">
            CF Meet Partner Terms
          </a>{" "}
          and{" "}
          <a href="https://cfmeet.com/privacy" target="_blank" rel="noopener" className="text-primary underline">
            Privacy Policy
          </a>
          .
        </span>
      </label>
      {error ? <ErrorState error={error} compact /> : null}
      {expired ? (
        <Button type="button" onClick={onRestart}>
          Start again
        </Button>
      ) : (
        <Button variant="primary" size="lg" type="submit" loading={busy} disabled={!valid}>
          Create account
        </Button>
      )}
    </form>
  );
}

function StarterStep({ result, onContinue }: { result: SignUpResult; onContinue: () => void }) {
  const [saved, setSaved] = React.useState(false);
  const key = result.starter.credential;
  return (
    <div className="grid gap-4">
      <div>
        <div className="mb-3 grid size-9 place-items-center rounded-lg bg-success/10">
          <KeyRound className="size-4 text-success" />
        </div>
        <h1 className="text-lg font-semibold tracking-tight">Welcome, {result.account.displayName.split(" ")[0]}</h1>
        <p className="mt-1 text-[13px] text-muted-foreground">Your workspace is ready. {key ? "Here is your Sandbox API key." : "Create your first API key from the console."}</p>
      </div>
      {key ? (
        <>
          <div className="rounded-md border border-warning/30 bg-warning/10 p-3 text-[13px]">
            Copy this key now and keep it on your server. <strong>You won&apos;t see it again.</strong> Never put it in a browser or mobile app.
          </div>
          <CopyField value={key.secret} label="Sandbox API key" />
          <label className="flex items-center gap-2 text-[13px]">
            <Checkbox checked={saved} onCheckedChange={(v) => setSaved(v === true)} />I have stored the key somewhere safe
          </label>
        </>
      ) : result.starter.status === "PARTIAL" ? (
        <p className="rounded-md border border-border bg-muted/50 p-3 text-[13px] text-muted-foreground">We&apos;re still finishing your setup. Your project appears in a moment; then create a key under API keys.</p>
      ) : null}
      <Button variant="primary" size="lg" disabled={Boolean(key) && !saved} onClick={onContinue}>
        Go to the console <ArrowRight />
      </Button>
      <p className="text-center text-xs text-muted-foreground">
        Next: <Link className="text-primary hover:underline" href="/docs">make your first call</Link>
      </p>
    </div>
  );
}
