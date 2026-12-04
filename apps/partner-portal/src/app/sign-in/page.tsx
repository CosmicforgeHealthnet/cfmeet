import type { Metadata } from "next";
import { Suspense } from "react";

import { AuthFlow } from "@/components/auth/AuthFlow";

export const metadata: Metadata = { title: "Sign in" };

export default function SignInPage() {
  return (
    <Suspense fallback={null}>
      <AuthFlow />
    </Suspense>
  );
}
