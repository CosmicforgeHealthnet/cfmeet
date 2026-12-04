import type { Metadata } from "next";

import { DocsPage } from "@/components/pages/DocsPage";

export const metadata: Metadata = { title: "Docs" };

export default function Route() {
  return <DocsPage />;
}
