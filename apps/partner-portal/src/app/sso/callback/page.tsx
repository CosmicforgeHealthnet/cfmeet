import type { Metadata } from "next";
import { Suspense } from "react";

import { SsoCallback } from "@/components/auth/SsoCallback";

export const metadata: Metadata = { title: "Signing you in" };

export default function SsoCallbackPage() {
  return (
    <Suspense fallback={null}>
      <SsoCallback />
    </Suspense>
  );
}
