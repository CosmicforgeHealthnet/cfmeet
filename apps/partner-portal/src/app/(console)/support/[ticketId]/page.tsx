import type { Metadata } from "next";

import { TicketPage } from "@/components/pages/SupportPage";

export const metadata: Metadata = { title: "Support ticket" };

export default async function Route({ params }: { params: Promise<{ ticketId: string }> }) {
  const { ticketId } = await params;
  return <TicketPage ticketId={ticketId} />;
}
