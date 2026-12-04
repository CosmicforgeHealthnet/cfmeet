import type { Metadata } from "next";

import { ProjectDetailPage } from "@/components/pages/ProjectsPage";

export const metadata: Metadata = { title: "Project" };

export default async function Route({ params }: { params: Promise<{ projectId: string }> }) {
  const { projectId } = await params;
  return <ProjectDetailPage projectId={projectId} />;
}
