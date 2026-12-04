import type { Metadata } from "next";

import { SupportPage } from "@/components/pages/SupportPage";

export const metadata: Metadata = { title: "Support" };

export default function Route() {
  return <SupportPage />;
}
