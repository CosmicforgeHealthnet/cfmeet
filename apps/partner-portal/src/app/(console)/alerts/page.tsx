import type { Metadata } from "next";

import { AlertsPage } from "@/components/pages/AccountPages";

export const metadata: Metadata = { title: "Alerts" };

export default function Route() {
  return <AlertsPage />;
}
