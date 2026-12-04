import type { Metadata } from "next";

import { TeamPage } from "@/components/pages/TeamPage";

export const metadata: Metadata = { title: "Team" };

export default function Route() {
  return <TeamPage />;
}
