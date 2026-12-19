interface MediaParticipant {
  identity: string;
  attributes?: Readonly<Record<string, string>>;
  metadata?: string;
  isLocal: boolean;
  isActive: boolean;
}

/** Match the Meeting Service participant across media sessions and room moves. */
export function meetingParticipantKey(participant: Pick<MediaParticipant, "identity" | "attributes" | "metadata">): string {
  const fromAttributes = participant.attributes?.participantId;
  if (fromAttributes) return fromAttributes;
  try {
    const metadata = participant.metadata ? JSON.parse(participant.metadata) as { participantId?: unknown } : null;
    if (typeof metadata?.participantId === "string" && metadata.participantId) return metadata.participantId;
  } catch { /* Older credentials can carry non-JSON metadata. */ }
  return `livekit:${participant.identity}`;
}

export function meetingRoomPresence(participants: readonly MediaParticipant[], localParticipantId: string, connected: boolean) {
  const roomPresence = new Map<string, "connected" | "connecting">();
  if (!connected) return roomPresence;
  for (const participant of participants) {
    const id = participant.isLocal ? localParticipantId : meetingParticipantKey(participant);
    if (participant.isLocal || participant.isActive) roomPresence.set(id, "connected");
    else if (!roomPresence.has(id)) roomPresence.set(id, "connecting");
  }
  return roomPresence;
}
