import type { Metadata } from "next";

import { SecurityPage } from "@/components/pages/AccountPages";

export const metadata: Metadata = { title: "Security" };

export default function Route() {
  return <SecurityPage />;
}
