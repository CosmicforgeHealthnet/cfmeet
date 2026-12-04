import type { Metadata } from "next";

import { KeysPage } from "@/components/pages/KeysPage";

export const metadata: Metadata = { title: "API keys" };

export default function Route() {
  return <KeysPage />;
}
