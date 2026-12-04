import type { Metadata } from "next";

import { GoLivePage } from "@/components/pages/GoLivePage";

export const metadata: Metadata = { title: "Go live" };

export default function Route() {
  return <GoLivePage />;
}
