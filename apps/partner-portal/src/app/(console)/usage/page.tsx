import type { Metadata } from "next";

import { UsagePage } from "@/components/pages/UsagePage";

export const metadata: Metadata = { title: "Usage" };

export default function Route() {
  return <UsagePage />;
}
