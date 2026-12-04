import type { Metadata } from "next";

import { SettingsPage } from "@/components/pages/SettingsPage";

export const metadata: Metadata = { title: "Settings" };

export default function Route() {
  return <SettingsPage />;
}
