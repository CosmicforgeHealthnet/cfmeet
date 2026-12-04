import type { Metadata } from "next";

import { AccountPage } from "@/components/pages/AccountPages";

export const metadata: Metadata = { title: "Account" };

export default function Route() {
  return <AccountPage />;
}
