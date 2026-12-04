import type { Metadata } from "next";

import { WebhooksPage } from "@/components/pages/WebhooksPage";

export const metadata: Metadata = { title: "Webhooks" };

export default function Route() {
  return <WebhooksPage />;
}
