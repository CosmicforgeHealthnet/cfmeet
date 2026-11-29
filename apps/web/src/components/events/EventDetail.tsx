"use client";

/**
 * One event (ADR 0071): when (viewer's zone and the event's), recurrence, next occurrences,
 * place, people, RSVP, the viewer's own reminders, joining (the linked CF Meet meeting, or
 * a call in the event's chat), sharing into a chat, the calendar file, and the organizers'
 * edit / cancel / delete. Anything the viewer may not see is a 404: "isn't available".
 *
 * A repeating event offers "This event / All events" for editing, cancelling and answering:
 * "This event" is the occurrence picked in "Next occurrences" (the next one by default).
 */
import { useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Ban, CalendarClock, CalendarPlus, ChevronLeft, Download, MapPin, MessageSquare, Pencil, Phone, Repeat, Send, Trash2, UserPlus, Users, Video, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { viewerTimeZone } from "@/lib/meeting-time";
import { callHref } from "@/lib/communications/comms-core";
import { useEvent, useEventAttendees, useEventChanged, useRespond } from "@/hooks/v2/useEvents";
import { useCommunityMembers } from "@/hooks/v2/useCommunities";
import { eventErrorMessage, eventsService, isNotFound, isVersionConflict, saveCalendarFile, type EventAttendee } from "@/services/v2/events.service";
import {
  LIMITS, buildOccurrencePatch, eventShareText, isRepeating, meetingTarget, occurrenceForm, occurrenceKey, occurrenceLocation,
  occurrenceResponse, occurrenceTitle, recurrenceSummary, localDate, validateOccurrenceForm,
  type CalendarEvent, type Occurrence, type OccurrenceFormState, type RsvpResponse,
} from "@/lib/events/core";
import EventForm, { PeoplePicker, RemindersEditor } from "./EventForm";
import { EventCover, TypeBadge, WhenLines, field, sectionTitle, useMessagingSnapshot, usePrincipalNames } from "./event-ui";

type Which = "ONE" | "ALL";

/** "Sat 12 Dec" of an occurrence in the viewer's zone (an all-day one in its own). */
function occurrenceDay(o: Occurrence, event: CalendarEvent, zone: string): string {
  return new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric", month: "short", timeZone: event.allDay ? event.timeZone || zone : zone }).format(new Date(o.startsAt));
}

/** The occurrence "This event" means: the one picked, else the next one. */
function pickedOccurrence(event: CalendarEvent, picked: string | null): Occurrence | null {
  const list = event.upcomingOccurrences ?? [];
  return (picked ? list.find((o) => occurrenceKey(o) === picked) : null) ?? event.nextOccurrence ?? list.find((o) => !o.cancelled) ?? null;
}

const RSVP: { value: RsvpResponse; label: string; count: (c: CalendarEvent["counts"]) => number }[] = [
  { value: "GOING", label: "Going", count: (c) => c.going },
  { value: "MAYBE", label: "Maybe", count: (c) => c.maybe },
  { value: "NOT_GOING", label: "Not going", count: (c) => c.notGoing },
];
const ROLE_LABEL: Record<string, string> = { ORGANIZER: "Organizer", CO_ORGANIZER: "Co-organizer", INVITEE: "Invited", MEMBER: "Chat member" };

export default function EventDetail({ eventId }: { eventId: string }) {
  const router = useRouter();
  const zone = useMemo(() => viewerTimeZone(), []);
  const query = useEvent(eventId);
  const changed = useEventChanged();
  const [editing, setEditing] = useState(false);
  const [dialog, setDialog] = useState<"cancel" | "delete" | "share" | "invite" | "edit-which" | "occurrence" | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [picked, setPicked] = useState<string | null>(null);

  if (query.isPending) return <div className="flex justify-center py-24" role="status" aria-label="Loading event"><Spinner /></div>;
  if (query.isError) {
    return (
      <div className="mx-auto max-w-xl px-4 py-16 text-center">
        <span className="mx-auto flex size-14 items-center justify-center rounded-2xl bg-muted text-muted-foreground"><CalendarClock className="size-7" aria-hidden /></span>
        <h1 className="mt-4 text-xl font-semibold">{isNotFound(query.error) ? "This event isn't available" : "The event couldn't be loaded"}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{isNotFound(query.error) ? "It may have been deleted, or you're no longer one of its people." : eventErrorMessage(query.error)}</p>
        <div className="mt-5 flex justify-center gap-2">
          {!isNotFound(query.error) ? <Button variant="outline" size="sm" onClick={() => void query.refetch()}>Try again</Button> : null}
          <Button size="sm" asChild><Link href="/dashboard/events">All events</Link></Button>
        </div>
      </div>
    );
  }
  const event = query.data;
  const occurrence = isRepeating(event) ? pickedOccurrence(event, picked) : null;
  return (
    <>
      <EventView event={event} zone={zone} status={status} setStatus={setStatus} picked={occurrence} onPick={setPicked}
        onEdit={() => (occurrence && !occurrence.cancelled ? setDialog("edit-which") : setEditing(true))} onDialog={setDialog} />
      <EventForm open={editing} event={event} onClose={() => setEditing(false)} onSaved={(saved) => { setEditing(false); changed(saved); setStatus("Event saved."); void query.refetch(); }} />
      {dialog === "edit-which" && occurrence ? (
        <EditWhichDialog event={event} occurrence={occurrence} zone={zone} onClose={() => setDialog(null)}
          onChoose={(which) => { if (which === "ALL") { setDialog(null); setEditing(true); } else setDialog("occurrence"); }} />
      ) : null}
      {dialog === "occurrence" && occurrence ? (
        <OccurrenceDialog event={event} occurrence={occurrence} onClose={() => setDialog(null)} onReload={() => void query.refetch()}
          onDone={(saved) => { setDialog(null); changed(saved); setPicked(null); setStatus("This date was changed. The other dates stay as they are."); void query.refetch(); }} />
      ) : null}
      {dialog === "cancel" ? <CancelDialog event={event} occurrence={occurrence && !occurrence.cancelled ? occurrence : null} zone={zone} onClose={() => setDialog(null)}
        onDone={(saved, which) => { setDialog(null); changed(saved); void query.refetch(); setStatus(which === "ONE" ? "This date was cancelled. Everyone on the event is told." : "Event cancelled. Everyone on it is told."); }} /> : null}
      {dialog === "delete" ? <DeleteDialog event={event} onClose={() => setDialog(null)} onDone={() => { changed(null, event.eventId); router.push("/dashboard/events"); }} /> : null}
      {dialog === "share" ? <ShareDialog event={event} onClose={() => setDialog(null)} onDone={(title) => { setDialog(null); setStatus(`Shared in ${title}.`); }} /> : null}
      {dialog === "invite" ? <InviteDialog event={event} onClose={() => setDialog(null)} onDone={(n) => { setDialog(null); changed(null, event.eventId); void query.refetch(); setStatus(`${n} ${n === 1 ? "person" : "people"} invited.`); }} /> : null}
    </>
  );
}

function EventView({ event, zone, status, setStatus, picked, onPick, onEdit, onDialog }: {
  event: CalendarEvent; zone: string; status: string | null; setStatus: (s: string | null) => void;
  /** The occurrence "This event" means (repeating events only). */
  picked: Occurrence | null; onPick: (key: string) => void;
  onEdit: () => void; onDialog: (d: "cancel" | "delete" | "share" | "invite") => void;
}) {
  const { snapshot } = useMessagingSnapshot();
  const me = snapshot?.identity?.principalId ?? null;
  const cancelled = event.state === "CANCELLED";
  const [now] = useState(() => Date.now());
  const ended = !cancelled && !event.nextOccurrence && Date.parse(event.seriesEndsAt ?? event.endsAt) <= now;
  const occurrence: Occurrence = picked ?? event.nextOccurrence ?? { startsAt: event.startsAt, endsAt: event.endsAt };
  const repeating = isRepeating(event);
  const [which, setWhich] = useState<Which>("ALL");
  const one = repeating && which === "ONE" && !!picked;
  const chat = event.conversationId ? snapshot?.conversations.find((c) => c.id === event.conversationId) ?? null : null;
  const organizers = [event.organizerPrincipalId, ...(event.coOrganizerPrincipalIds ?? [])];
  const attendees = useEventAttendees(event.eventId);
  const people = attendees.data?.attendees ?? [];
  const name = usePrincipalNames([...organizers, ...people.map((p) => p.principalId)], event.conversationId ? [event.conversationId] : []);
  const respond = useRespond(event.eventId);
  const changed = useEventChanged();
  const reminders = useMutation({
    mutationFn: (minutes: number[]) => eventsService.setReminders(event.eventId, minutes),
    onSuccess: (minutes) => { changed({ ...event, myReminders: minutes }); setStatus("Reminders saved."); },
  });
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const meeting = event.type === "ONLINE" ? meetingTarget(event, origin) : null;
  // A call: in the event's chat; a personal event: the direct chat with the organizer, if there is one.
  const direct = !event.conversationId && event.organizerPrincipalId !== me
    ? snapshot?.conversations.find((c) => c.contextClass !== "GROUP" && c.members.length === 2 && c.members.includes(event.organizerPrincipalId)) ?? null
    : null;
  const callConversation = event.conversationId ?? direct?.id ?? null;
  const [exporting, setExporting] = useState(false);
  const exportIcs = async () => {
    setExporting(true);
    try {
      saveCalendarFile(await eventsService.exportEvent(event.eventId), event.title);
      setStatus("Calendar file downloaded.");
    } catch (e) {
      setStatus(eventErrorMessage(e));
    } finally {
      setExporting(false);
    }
  };
  const answerable = !cancelled && !ended && event.myRole !== "ORGANIZER" && !(one && picked?.cancelled);
  const myAnswer = one ? occurrenceResponse(picked, event) : event.myResponse;
  const isNext = !!picked && !!event.nextOccurrence && occurrenceKey(picked) === occurrenceKey(event.nextOccurrence);
  const grouped = RSVP.map((r) => ({ ...r, people: people.filter((p) => p.response === r.value) }));
  const awaiting = people.filter((p) => !p.response && p.role !== "ORGANIZER");

  return (
    <div className="mx-auto w-full max-w-4xl px-4 pb-24 pt-4 sm:px-6 md:pb-10">
      <Link href="/dashboard/events" className="inline-flex items-center gap-1 text-sm font-medium text-muted-foreground hover:text-foreground"><ChevronLeft className="size-4" />Events</Link>
      <p aria-live="polite" role="status" className="sr-only">{status}</p>

      <div className="mt-3 overflow-hidden rounded-3xl border border-border bg-card">
        <EventCover mediaId={event.coverMediaId} className="h-40 w-full sm:h-56" alt={`Cover of ${event.title}`} />
        <div className="p-5 sm:p-7">
          {cancelled ? (
            <div role="alert" className="mb-4 flex gap-3 rounded-2xl border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">
              <Ban className="mt-0.5 size-4 shrink-0" aria-hidden />
              <span><span className="font-semibold">This event was cancelled</span>{event.cancelledAt ? ` on ${new Date(event.cancelledAt).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}` : ""}.{event.cancelReason ? <span className="mt-0.5 block text-destructive/90">&ldquo;{event.cancelReason}&rdquo;</span> : null}</span>
            </div>
          ) : ended ? <p className="mb-4 rounded-2xl bg-muted px-3 py-2 text-sm text-muted-foreground">This event has ended.</p> : null}

          <div className="flex flex-wrap items-start gap-3">
            <h1 className={cn("min-w-0 flex-1 text-2xl font-bold tracking-tight", cancelled && "text-muted-foreground line-through")}>{event.title}</h1>
            <TypeBadge type={event.type} className="mt-1.5" />
          </div>

          <dl className="mt-4 space-y-3 text-sm">
            <div className="flex gap-3"><dt className="sr-only">When</dt><CalendarClock className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
              <dd><WhenLines startsAt={occurrence.startsAt} endsAt={occurrence.endsAt} event={event} viewerZone={zone} withYear />
                {repeating && picked ? (
                  <span className="block text-xs text-muted-foreground" data-testid="event-picked-occurrence">
                    {isNext ? "Next occurrence" : "Selected date"}
                    {picked.cancelled ? " · cancelled" : picked.modified ? " · changed for this date" : ""}
                    {picked.title && picked.title !== event.title ? ` · “${picked.title}”` : ""}
                    {picked.location && picked.location !== event.location ? ` · ${picked.location}` : ""}
                  </span>
                ) : null}
              </dd>
            </div>
            {event.recurrence ? (
              <div className="flex gap-3"><dt className="sr-only">Repeats</dt><Repeat className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <dd>{recurrenceSummary(event.recurrence, localDate(event.startsAt, event.timeZone))}</dd>
              </div>
            ) : null}
            {event.location ? (
              <div className="flex gap-3"><dt className="sr-only">Location</dt><MapPin className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <dd className="whitespace-pre-wrap break-words">{event.location}</dd>
              </div>
            ) : null}
            {event.scope === "COMMUNITY" && event.communityId ? (
              <div className="flex gap-3"><dt className="sr-only">Community</dt><Users className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <dd><Link className="font-medium text-primary hover:underline" href={`/dashboard/communities/${encodeURIComponent(event.communityId)}`}>Open the community</Link></dd>
              </div>
            ) : null}
            {event.scope === "ORGANIZATION" ? (
              <div className="flex gap-3"><dt className="sr-only">Organization</dt><Users className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <dd>Organization event: every member of the organization can see it and answer.</dd>
              </div>
            ) : null}
            {event.conversationId ? (
              <div className="flex gap-3"><dt className="sr-only">Chat</dt><MessageSquare className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <dd><Link className="font-medium text-primary hover:underline" href={`/dashboard/messages?conversation=${encodeURIComponent(event.conversationId)}`}>{chat?.title ?? "Open the chat"}</Link></dd>
              </div>
            ) : null}
            <div className="flex gap-3"><dt className="sr-only">Organizers</dt><Users className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
              <dd>Organized by <span className="font-medium">{name(event.organizerPrincipalId, "the organizer")}</span>
                {event.coOrganizerPrincipalIds?.length ? <> with {event.coOrganizerPrincipalIds.map((p) => name(p)).join(", ")}</> : null}
              </dd>
            </div>
          </dl>

          {event.description ? <p className="mt-5 whitespace-pre-wrap break-words text-sm leading-relaxed">{event.description}</p> : null}

          {/* Join, share, calendar */}
          <div className="mt-6 flex flex-wrap gap-2">
            {!cancelled && meeting ? (
              meeting.external
                ? <Button asChild><a href={meeting.href} target="_blank" rel="noopener noreferrer"><Video className="size-4" />Join meeting</a></Button>
                : <Button asChild><Link href={meeting.href}><Video className="size-4" />Join meeting</Link></Button>
            ) : null}
            {!cancelled && event.type === "CALL" && callConversation ? (
              <Button asChild><Link href={callHref({ conversationId: callConversation }, "VOICE", chat?.title ?? event.title)}><Phone className="size-4" />Join call</Link></Button>
            ) : null}
            {!cancelled && snapshot ? <Button variant="outline" onClick={() => onDialog("share")}><Send className="size-4" />Share in a chat</Button> : null}
            <Button variant="outline" onClick={() => void exportIcs()} disabled={exporting}>{exporting ? <Spinner size="sm" /> : <Download className="size-4" />}Add to calendar</Button>
          </div>
          {status ? <p className="mt-3 text-sm text-muted-foreground">{status}</p> : null}

          {/* Organizers */}
          {event.canEdit || event.canDelete ? (
            <div className="mt-4 flex flex-wrap gap-2 border-t border-border pt-4">
              {event.canEdit && !cancelled ? <Button variant="ghost" size="sm" onClick={onEdit}><Pencil className="size-4" />Edit</Button> : null}
              {event.canEdit && !cancelled && event.scope !== "ORGANIZATION" ? <Button variant="ghost" size="sm" onClick={() => onDialog("invite")}><UserPlus className="size-4" />Invite people</Button> : null}
              {event.canEdit && !cancelled && !ended ? <Button variant="ghost" size="sm" className="text-destructive hover:bg-destructive/10" onClick={() => onDialog("cancel")}><Ban className="size-4" />Cancel event</Button> : null}
              {event.canDelete ? <Button variant="ghost" size="sm" className="text-destructive hover:bg-destructive/10" onClick={() => onDialog("delete")}><Trash2 className="size-4" />Delete</Button> : null}
            </div>
          ) : null}
        </div>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="space-y-5">
          {/* RSVP */}
          <section className="rounded-3xl border border-border bg-card p-5" aria-labelledby="rsvp-title">
            <h2 id="rsvp-title" className={sectionTitle}>{answerable ? "Are you going?" : "Answers"}</h2>
            {repeating && picked && !cancelled && !ended && event.myRole !== "ORGANIZER" ? (
              <WhichToggle value={which} onChange={setWhich} label="Answer for" one={`This event (${occurrenceDay(picked, event, zone)})`} />
            ) : null}
            <div role="group" aria-label="Your answer" className="mt-3 grid grid-cols-3 gap-2">
              {RSVP.map((r) => {
                const on = myAnswer === r.value;
                return (
                  <button key={r.value} type="button" aria-pressed={on} disabled={!answerable || respond.isPending}
                    onClick={() => respond.mutate({ response: r.value, occurrenceStartsAt: one && picked ? occurrenceKey(picked) : null })}
                    className={cn("flex flex-col items-center rounded-2xl border px-2 py-2.5 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40 disabled:cursor-default",
                      on ? "border-primary bg-primary text-primary-foreground" : "border-border hover:bg-muted disabled:hover:bg-transparent")}>
                    {r.label}<span className={cn("text-xs tabular-nums", on ? "text-primary-foreground/80" : "text-muted-foreground")}>{r.count(event.counts)}</span>
                  </button>
                );
              })}
            </div>
            <p className="mt-2 text-xs text-muted-foreground">{event.counts.awaiting} not answered yet{event.recurrence ? (one ? " · your answer applies to this date only" : " · your answer applies to every occurrence") : ""}</p>
            {one && picked?.cancelled ? <p className="mt-1 text-xs text-muted-foreground">This date was cancelled.</p> : null}
            {respond.isError ? <p role="alert" className="mt-2 text-sm text-destructive">{eventErrorMessage(respond.error)}</p> : null}
          </section>

          {/* People */}
          <section className="rounded-3xl border border-border bg-card p-5" aria-labelledby="people-title">
            <h2 id="people-title" className={sectionTitle}>People</h2>
            {attendees.isPending ? <Spinner size="sm" className="mt-3" /> : attendees.isError ? <p role="alert" className="mt-3 text-sm text-destructive">{eventErrorMessage(attendees.error)}</p> : (
              <div className="mt-3 space-y-4">
                {grouped.filter((g) => g.people.length).map((g) => (
                  <PeopleGroup key={g.value} title={g.label} people={g.people} name={name} event={event} />
                ))}
                {awaiting.length ? <PeopleGroup title="Not answered" people={awaiting} name={name} event={event} /> : null}
                {!people.length ? <p className="text-sm text-muted-foreground">{event.scope === "CONVERSATION" ? "Everyone in the chat can answer." : event.scope === "ORGANIZATION" ? "Everyone in the organization can answer." : "No one has been invited yet."}</p> : null}
              </div>
            )}
          </section>
        </div>

        <div className="space-y-5">
          {event.upcomingOccurrences?.length && event.recurrence ? (
            <section className="rounded-3xl border border-border bg-card p-5" aria-labelledby="next-title">
              <h2 id="next-title" className={sectionTitle}>Next occurrences</h2>
              <p className="mt-1 text-xs text-muted-foreground">Pick a date to change, cancel or answer for it alone.</p>
              <ul className="mt-3 space-y-1 text-sm">
                {event.upcomingOccurrences.map((o) => {
                  const key = occurrenceKey(o);
                  const on = !!picked && occurrenceKey(picked) === key;
                  return (
                    <li key={key}>
                      <button type="button" aria-pressed={on} onClick={() => onPick(key)}
                        className={cn("w-full rounded-xl px-2 py-1.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40", on ? "bg-primary/10" : "hover:bg-muted")}>
                        <span className={cn(o.cancelled && "text-muted-foreground line-through")}><WhenLines startsAt={o.startsAt} endsAt={o.endsAt} event={event} viewerZone={zone} /></span>
                        {o.cancelled ? <span className="block text-xs font-medium text-destructive">Cancelled</span>
                          : o.modified ? <span className="block text-xs text-muted-foreground">Changed: {occurrenceTitle(o, event)}{occurrenceLocation(o, event) ? ` · ${occurrenceLocation(o, event)}` : ""}</span> : null}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </section>
          ) : null}
          {!cancelled && !ended ? (
            <section className="rounded-3xl border border-border bg-card p-5" aria-labelledby="reminders-title">
              <h2 id="reminders-title" className={sectionTitle}>Your reminders</h2>
              <p className="mb-3 mt-1 text-xs text-muted-foreground">Only you get these.</p>
              <RemindersEditor value={event.myReminders ?? []} onChange={(v) => reminders.mutate(v)} disabled={reminders.isPending} />
              {reminders.isError ? <p role="alert" className="mt-2 text-sm text-destructive">{eventErrorMessage(reminders.error)}</p> : null}
            </section>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function PeopleGroup({ title, people, name, event }: { title: string; people: EventAttendee[]; name: (p: string) => string; event: CalendarEvent }) {
  const changed = useEventChanged();
  const remove = useMutation({
    mutationFn: (principalId: string) => eventsService.removeInvitee(event.eventId, principalId),
    onSuccess: () => changed(null, event.eventId),
  });
  return (
    <div>
      <p className="mb-1.5 text-sm font-medium">{title} <span className="font-normal text-muted-foreground">· {people.length}</span></p>
      <ul className="space-y-1">
        {people.map((p) => (
          <li key={p.principalId} className="flex items-center gap-3 rounded-xl px-1 py-1">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-primary/10 text-xs font-semibold text-primary" aria-hidden>{name(p.principalId).slice(0, 1).toUpperCase()}</span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm">{name(p.principalId)}</span>
              <span className="block text-xs text-muted-foreground">{ROLE_LABEL[p.role] ?? p.role}</span>
            </span>
            {event.canEdit && p.role === "INVITEE" && event.state === "ACTIVE" ? (
              <button type="button" onClick={() => remove.mutate(p.principalId)} disabled={remove.isPending} aria-label={`Remove ${name(p.principalId)} from the event`}
                className="flex size-8 items-center justify-center rounded-full text-muted-foreground hover:bg-muted hover:text-foreground"><X className="size-4" /></button>
            ) : null}
          </li>
        ))}
      </ul>
      {remove.isError ? <p role="alert" className="text-xs text-destructive">{eventErrorMessage(remove.error)}</p> : null}
    </div>
  );
}

function SmallDialog({ title, description, onClose, children }: { title: string; description?: string; onClose: () => void; children: React.ReactNode }) {
  return (
    <Dialog open onOpenChange={(v) => { if (!v) onClose(); }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader className="text-left">
          <DialogTitle>{title}</DialogTitle>
          {description ? <DialogDescription>{description}</DialogDescription> : null}
        </DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  );
}

/** "This event (Sat 12 Dec)" / "All events" for a repeating event. */
function WhichToggle({ value, onChange, label, one }: { value: Which; onChange: (v: Which) => void; label: string; one: string }) {
  return (
    <div role="radiogroup" aria-label={label} className="mt-3 grid grid-cols-2 gap-2">
      {([["ONE", one], ["ALL", "All events"]] as const).map(([v, text]) => (
        <button key={v} type="button" role="radio" aria-checked={value === v} onClick={() => onChange(v)}
          className={cn("rounded-xl border px-3 py-2 text-left text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40", value === v ? "border-primary bg-primary/10 font-medium" : "border-border hover:bg-muted")}>
          {text}
        </button>
      ))}
    </div>
  );
}

function EditWhichDialog({ event, occurrence, zone, onClose, onChoose }: { event: CalendarEvent; occurrence: Occurrence; zone: string; onClose: () => void; onChoose: (w: Which) => void }) {
  return (
    <SmallDialog title="Edit a repeating event" description={`"${event.title}" repeats. Change only one date, or every date?`} onClose={onClose}>
      <div className="grid gap-2">
        <Button variant="outline" className="justify-start" onClick={() => onChoose("ONE")}>This event ({occurrenceDay(occurrence, event, zone)})</Button>
        <Button variant="outline" className="justify-start" onClick={() => onChoose("ALL")}>All events</Button>
      </div>
      <p className="text-xs text-muted-foreground">Changing the time of all events removes the changes made to single dates.</p>
    </SmallDialog>
  );
}

/** Change ONE occurrence: its title, place and time (the other dates stay as they are). */
function OccurrenceDialog({ event, occurrence, onClose, onDone, onReload }: { event: CalendarEvent; occurrence: Occurrence; onClose: () => void; onDone: (e: CalendarEvent) => void; onReload: () => void }) {
  const [state, setState] = useState<OccurrenceFormState>(() => occurrenceForm(occurrence, event));
  const [problem, setProblem] = useState<string | null>(null);
  const set = <K extends keyof OccurrenceFormState>(k: K, v: OccurrenceFormState[K]) => setState((s) => ({ ...s, [k]: v }));
  const save = useMutation({
    mutationFn: async () => {
      const patch = buildOccurrencePatch(state, occurrence, event);
      return Object.keys(patch).length > 2 ? eventsService.updateOccurrence(event.eventId, patch) : event;
    },
    onSuccess: onDone,
  });
  const submit = () => {
    const p = validateOccurrenceForm(state, event);
    setProblem(p);
    if (!p) save.mutate();
  };
  return (
    <SmallDialog title="Edit this date" description="Only this date changes; the rest of the series stays as it is." onClose={onClose}>
      <form className="grid gap-3" onSubmit={(e) => { e.preventDefault(); submit(); }} noValidate>
        <label className="grid gap-1.5 text-sm font-medium">Title
          <input className={field} value={state.title} maxLength={LIMITS.title} onChange={(e) => set("title", e.target.value)} />
        </label>
        <label className="grid gap-1.5 text-sm font-medium">Location <span className="-mt-1 text-xs font-normal text-muted-foreground">Optional</span>
          <input className={field} value={state.location} maxLength={LIMITS.location} onChange={(e) => set("location", e.target.value)} />
        </label>
        <div className="grid grid-cols-2 gap-2">
          <label className="grid gap-1.5 text-sm font-medium">Starts
            <input type="date" className={field} value={state.startDate} onChange={(e) => set("startDate", e.target.value)} />
          </label>
          {!event.allDay ? <label className="grid gap-1.5 text-sm font-medium">Start time
            <input type="time" className={field} value={state.startTime} onChange={(e) => set("startTime", e.target.value)} />
          </label> : <span />}
          <label className="grid gap-1.5 text-sm font-medium">Ends
            <input type="date" className={field} value={state.endDate} min={state.startDate} onChange={(e) => set("endDate", e.target.value)} />
          </label>
          {!event.allDay ? <label className="grid gap-1.5 text-sm font-medium">End time
            <input type="time" className={field} value={state.endTime} onChange={(e) => set("endTime", e.target.value)} />
          </label> : <span />}
        </div>
        <p className="text-xs text-muted-foreground">Times are in the event&apos;s time zone ({event.timeZone || "UTC"}).</p>
        {problem || save.isError ? (
          <div role="alert" className="flex flex-wrap items-center gap-2 text-sm text-destructive">
            <span className="flex-1">{problem ?? eventErrorMessage(save.error)}</span>
            {save.isError && isVersionConflict(save.error) ? <Button type="button" size="sm" variant="outline" onClick={() => { onReload(); onClose(); }}>Load the latest</Button> : null}
          </div>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={save.isPending}>{save.isPending ? <Spinner size="sm" /> : null}Save this date</Button>
        </div>
      </form>
    </SmallDialog>
  );
}

function CancelDialog({ event, occurrence, zone, onClose, onDone }: { event: CalendarEvent; occurrence: Occurrence | null; zone: string; onClose: () => void; onDone: (e: CalendarEvent, which: Which) => void }) {
  const [reason, setReason] = useState("");
  const [which, setWhich] = useState<Which>(occurrence ? "ONE" : "ALL");
  const one = which === "ONE" && !!occurrence;
  const cancel = useMutation({
    mutationFn: () => eventsService.cancel(event.eventId, reason, one && occurrence ? occurrenceKey(occurrence) : null),
    onSuccess: (saved) => onDone(saved, one ? "ONE" : "ALL"),
  });
  const description = one
    ? `Everyone on "${event.title}" is told this date is cancelled. The other dates go ahead.`
    : `Everyone on "${event.title}" is told it's cancelled${event.recurrence ? ", for every occurrence" : ""}. It stays visible as cancelled.`;
  return (
    <SmallDialog title={one ? "Cancel this date?" : "Cancel this event?"} description={description} onClose={onClose}>
      {occurrence ? <WhichToggle value={which} onChange={setWhich} label="Cancel" one={`This event (${occurrenceDay(occurrence, event, zone)})`} /> : null}
      <label className="grid gap-1.5 text-sm font-medium">Reason <span className="-mt-1 text-xs font-normal text-muted-foreground">Optional, shown to everyone</span>
        <textarea value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} rows={3} className="rounded-xl border border-transparent bg-muted/70 px-3 py-2 text-sm focus:border-primary focus:bg-background focus:outline-none focus:ring-2 focus:ring-primary/20" />
      </label>
      {cancel.isError ? <p role="alert" className="text-sm text-destructive">{eventErrorMessage(cancel.error)}</p> : null}
      <div className="flex justify-end gap-2">
        <Button variant="outline" onClick={onClose}>Keep it</Button>
        <Button variant="destructive" onClick={() => cancel.mutate()} disabled={cancel.isPending}>{cancel.isPending ? <Spinner size="sm" /> : null}{one ? "Cancel this date" : "Cancel event"}</Button>
      </div>
    </SmallDialog>
  );
}

function DeleteDialog({ event, onClose, onDone }: { event: CalendarEvent; onClose: () => void; onDone: () => void }) {
  const remove = useMutation({ mutationFn: () => eventsService.remove(event.eventId), onSuccess: onDone });
  return (
    <SmallDialog title="Delete this event?" description={`"${event.title}" is removed for everyone, and no one is told. To let people know, cancel it first.`} onClose={onClose}>
      {remove.isError ? <p role="alert" className="text-sm text-destructive">{eventErrorMessage(remove.error)}</p> : null}
      <div className="flex justify-end gap-2">
        <Button variant="outline" onClick={onClose}>Keep it</Button>
        <Button variant="destructive" onClick={() => remove.mutate()} disabled={remove.isPending}>{remove.isPending ? <Spinner size="sm" /> : null}Delete</Button>
      </div>
    </SmallDialog>
  );
}

/** Post the event's link in one of the user's chats (the normal send path; the chat shows it as an event card). */
function ShareDialog({ event, onClose, onDone }: { event: CalendarEvent; onClose: () => void; onDone: (title: string) => void }) {
  const { engine, snapshot } = useMessagingSnapshot();
  const [search, setSearch] = useState("");
  const needle = search.trim().toLocaleLowerCase();
  const chats = (snapshot?.conversations ?? []).filter((c) => c.title && (!needle || c.title.toLocaleLowerCase().includes(needle))).slice(0, 100);
  const send = useMutation({
    mutationFn: async (conversationId: string) => {
      if (!engine) throw new Error("Chats aren't available here.");
      await engine.send(conversationId, eventShareText(window.location.origin, event));
      return snapshot?.conversations.find((c) => c.id === conversationId)?.title ?? "the chat";
    },
    onSuccess: onDone,
  });
  return (
    <SmallDialog title="Share in a chat" description="Sends a message with the event link. Only people who can see the event can open it." onClose={onClose}>
      <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search chats" aria-label="Search chats" className="h-10 w-full rounded-xl border border-transparent bg-muted/70 px-3 text-sm focus:border-primary focus:bg-background focus:outline-none focus:ring-2 focus:ring-primary/20" />
      <ul className="no-scrollbar max-h-72 space-y-1 overflow-y-auto">
        {chats.map((c) => (
          <li key={c.id}>
            <button type="button" onClick={() => send.mutate(c.id)} disabled={send.isPending} className="flex w-full items-center gap-3 rounded-xl px-2 py-2 text-left text-sm hover:bg-muted disabled:opacity-60">
              <span className="flex size-9 items-center justify-center rounded-full bg-primary/10 text-primary" aria-hidden>{c.contextClass === "GROUP" ? <Users className="size-4" /> : c.title.slice(0, 1).toUpperCase()}</span>
              <span className="min-w-0 flex-1 truncate">{c.title}</span>
              {send.isPending && send.variables === c.id ? <Spinner size="sm" /> : <Send className="size-4 text-muted-foreground" aria-hidden />}
            </button>
          </li>
        ))}
        {!chats.length ? <li className="px-2 py-3 text-sm text-muted-foreground">{needle ? "No chat matches." : "No chats yet."}</li> : null}
      </ul>
      {send.isError ? <p role="alert" className="text-sm text-destructive">{eventErrorMessage(send.error)}</p> : null}
    </SmallDialog>
  );
}

/** Invite more people: mutual contacts (personal) or members of the event's chat. */
function InviteDialog({ event, onClose, onDone }: { event: CalendarEvent; onClose: () => void; onDone: (n: number) => void }) {
  const { snapshot } = useMessagingSnapshot();
  const me = snapshot?.identity?.principalId ?? null;
  const attendees = useEventAttendees(event.eventId);
  const already = new Set([event.organizerPrincipalId, ...(event.coOrganizerPrincipalIds ?? []), ...(attendees.data?.attendees ?? []).filter((a) => a.role !== "MEMBER").map((a) => a.principalId)]);
  const [selected, setSelected] = useState<string[]>([]);
  const community = event.scope === "COMMUNITY" ? event.communityId ?? null : null;
  const personal = event.scope === "PERSONAL";
  const contacts = useQuery({ queryKey: ["v2", "messaging", "events", "eligible-contacts"], queryFn: eventsService.eligibleContacts, enabled: personal, staleTime: 60_000, retry: false });
  // A community event invites the community's members (ADR 0073), a chat event the chat's.
  const communityMembers = useCommunityMembers(community ?? "", !!community);
  const memberIds = useMemo(() => (community
    ? (communityMembers.data?.pages.flatMap((p) => p.members.map((m) => m.principalId)) ?? [])
    : (snapshot?.conversations.find((c) => c.id === event.conversationId)?.members ?? [])).filter((p) => p !== me), [community, communityMembers.data, snapshot?.conversations, event.conversationId, me]);
  const name = usePrincipalNames(memberIds, event.conversationId ? [event.conversationId] : []);
  const people = (personal ? contacts.data ?? [] : memberIds.map((p) => ({ principalId: p, name: name(p, "Member") }))).filter((p) => !already.has(p.principalId));
  const invite = useMutation({ mutationFn: () => eventsService.invite(event.eventId, selected), onSuccess: () => onDone(selected.length) });
  return (
    <SmallDialog title="Invite people" description={personal ? "Only your mutual contacts can be invited." : community ? "Invited members are asked directly; everyone in the community can already answer." : "Invited members are asked directly; everyone in the chat can already answer."} onClose={onClose}>
      <PeoplePicker label={personal ? "Contacts" : "Members"} people={people} selected={selected} onChange={setSelected} max={LIMITS.invitees}
        loading={personal ? contacts.isPending : community ? communityMembers.isPending : false} error={personal && contacts.isError ? eventErrorMessage(contacts.error) : null} />
      {invite.isError ? <p role="alert" className="text-sm text-destructive">{eventErrorMessage(invite.error)}</p> : null}
      <div className="flex justify-end gap-2">
        <Button variant="outline" onClick={onClose}>Close</Button>
        <Button onClick={() => invite.mutate()} disabled={!selected.length || invite.isPending}>{invite.isPending ? <Spinner size="sm" /> : <CalendarPlus className="size-4" />}Invite{selected.length ? ` ${selected.length}` : ""}</Button>
      </div>
    </SmallDialog>
  );
}
