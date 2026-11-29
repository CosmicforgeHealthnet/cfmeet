# ADR 0071 — Events belong to Messaging

Status: Accepted (product owner decision 2026-11-27: "nothing here goes under meeting
service"; Status, Channels, Communities and Events are Messaging features).
Amended 2026-11-29: organization events (decision 4) and single occurrences of repeating
events (decisions 5, 6 and 9), `cfmeet.messaging.http-api` 1.32.0 / common 1.44.0.

## Context

CF Meet users plan things with the people they chat with: a birthday dinner with friends,
a weekly stand-up of a group, a call with a contact. The owner's brief (item 19-20 of the
2026-11-28 handover) asks for personal, conversation, community and organization events with
RSVP, reminders, recurrence, ICS export and links to meetings, and an events dashboard
(upcoming, today, past, mine, invitations, accepted; list and calendar; search and filters).

The Meeting Service already schedules meetings. A second scheduler there would couple a
chat feature to the meeting app again, which ADR 0069 has just undone for Status and Channels.

## Decisions

1. **Messaging owns Events.** They live in `services/messaging/src/calendar/` (the name
   `events` is taken by Messaging's domain-event outbox): events, people, RSVP, reminders,
   recurrence, ICS, notices. Messaging's own database, under a separate additive migration
   history `messaging_events_seaql_migrations` (`m20261218_000046_events`): a previous
   Messaging image never reads it, so a rollback still boots. The customer API is
   `/v1/messaging/events/**` in `cfmeet.messaging.http-api` 1.27.0. Every operation is
   `EXCLUDED` from the public API Gateway (`FIRST_PARTY_EVENTS`): invitations are CF Meet
   personal contacts and CF Meet conversations.
2. **Reached through the relay only.** The CF Meet clients call
   `/api/v2/messaging/relay/v1/messaging/events/...`. The Meeting Service holds only allowlist
   entries in `relay.rs` `ROUTES` (idempotency-key forwarding for event creation) and forwards
   with the signed-in account's principal.
3. **Online events link to a meeting; there is no second scheduler.** The web picks one of the
   user's CF Meet meetings or creates one through the existing Meeting API, and the event
   stores only `meetingId` and / or `meetingUrl` (`https` only). Messaging never calls the
   Meeting Service and never reads its database. `CALL` events are joined as a call of the
   event's conversation (or of the organizer for personal events) by the client.
4. **Scopes and who may see an event** (one gate, `calendar::visible`; anything else is
   `404 NOT_FOUND`, indistinguishable from an event that does not exist):
   * `PERSONAL`: the organizer and the people on the event (co-organizers, invitees). An
     invitee must be one of the inviter's mutual, unblocked contacts at invitation time
     (Communications Hub `contacts/eligible`, as ADR 0069 decision 3; Communications
     unreachable is `503`). A Messaging block between the viewer and the organizer hides the
     event and refuses an invitation.
   * `CONVERSATION`: the organizer and the ACTIVE members of the conversation, decided live
     (leaving the conversation removes access at once; a person on the event who is no longer
     a member does not see it). The organizer must be a member allowed to send when creating
     it; co-organizers and invitees must be ACTIVE members.
   * `ORGANIZATION` (with `organizationId`; amended in `cfmeet.messaging.http-api` 1.32.0 /
     common 1.44.0): the organizer and the organization's ACTIVE members, as the
     Organizations Service answers, asked live on every read of the event. Messaging never
     reads the Organizations database: it calls the existing internal read
     `POST /internal/v1/organizations/memberships/resolve` (`cfmeet.organizations.internal-api`,
     permission `organization.read`, which the service-auth registry already lets
     Organizations grant to `cfmeet.messaging`) with the person's CF Meet account (the
     principal's Platform Access reference `cfmeet-user:<uuid>`; a principal without one
     belongs to no organization) and the organization id. Only the organization's `OWNER`s
     and `ADMIN`s of an ACTIVE organization create one (`403 NOT_ORGANIZATION_ADMIN` for
     other members, `404` for non-members). Every member sees it, so it takes no invitees
     (`400 ORGANIZATION_EVENT_HAS_NO_INVITEES`); co-organizers must be members. **Fail
     closed**: Organizations (or Platform Access) refused, unreachable or unreadable is
     `503 ORGANIZATIONS_UNAVAILABLE` for the event; a list then leaves organization events
     out (the rest of the list still works). Without `CF_ORGANIZATIONS_BASE_URL` creating
     one stays `422 CONTEXT_NOT_ALLOWED / EVENT_SCOPE_NOT_AVAILABLE`. A list asks
     Organizations for the caller's memberships only when the environment holds an
     organization event. Counts treat the organization like a personal event (awaiting =
     co-organizers without an answer). Invitation, cancellation and reminder notices of an
     organization event go to the people on it or with a reminder on it; organization
     membership is not re-checked when a notice is relayed (opening the event re-checks it).
     `messaging_events.organization_id` (checked: set exactly for `ORGANIZATION`) comes with
     `m20261223_000051_event_exceptions`.
   * `COMMUNITY` (with `communityId`; amended when Communities, ADR 0073, joined Events in
     `cfmeet.messaging.http-api` 1.31.0 / common 1.43.0): the organizer and the community's
     ACTIVE members, decided live by the communities module (`communities::is_active_member`
     and the matching SQL condition; leaving or being removed from the community, or the
     community being deleted, removes access at once). Only the community's owner and admins
     create one (`403 NOT_COMMUNITY_ADMIN` for other members, `404` for non-members);
     co-organizers and invitees must be ACTIVE members. Counts treat ACTIVE members without
     an answer as awaiting, as for a conversation event. `messaging_events.community_id`
     (checked: set exactly for `COMMUNITY`) is part of the Events migration, which no
     released image had applied.
5. **People and RSVP.** One organizer, at most 10 co-organizers (organizer only changes them),
   at most 500 invitees. RSVP `GOING` / `MAYBE` / `NOT_GOING` applies to the whole series and
   replaces the person's per-occurrence answers; with `occurrenceStartsAt` (an occurrence's
   original start) it applies to that date only and overrides the series answer there
   (`messaging_event_occurrence_responses`; a cancelled or finished occurrence is `409`). A
   conversation member who answers without an invitation is recorded as `MEMBER`. Counts
   (series answers only):
   going, maybe, not going and awaiting (invitees without an answer; for a conversation event,
   ACTIVE members without an answer). Organizer and co-organizers edit, invite and cancel; only
   the organizer deletes. A cancelled or finished event takes no answers (`409`).
6. **Time and recurrence.** `startsAt` / `endsAt` are UTC instants with an IANA `timeZone`
   (validated against the bundled tz database) and `allDay` (both instants local midnights).
   Recurrence is an RRULE subset: `FREQ=DAILY|WEEKLY|MONTHLY`, `INTERVAL` 1-99, `COUNT` 1-730
   or `UNTIL` (a local date, inclusive, at most 5 years after the start), `BYDAY` (WEEKLY only;
   the start must fall on one of the days). Occurrences are expanded server-side in the
   event's time zone (a weekly 10:00 stays 10:00 across daylight-saving changes; a local time
   skipped by a change moves forward; a MONTHLY day missing from a month is skipped, as RFC
   5545 does). `seriesEndsAt` (the last occurrence's end, `NULL` for an open series) bounds
   every query.

   **Single occurrences** (amended, `m20261223_000051_event_exceptions`, contract 1.32.0):
   an occurrence is named by its ORIGINAL start (the iCalendar `RECURRENCE-ID`), shown as
   `occurrenceStartsAt` on every occurrence. Organizers change one occurrence of a repeating
   event with `PATCH /events/{eventId}` and `occurrenceStartsAt` (only `title`, `location`,
   `startsAt`, `endsAt`, `version`; `null` returns a title / location to the series'; a new
   start alone keeps the length; it can't move before the series' first occurrence or onto
   another occurrence's start, `409 OCCURRENCE_TIME_TAKEN`) and cancel one with
   `POST /events/{eventId}/cancel` and `occurrenceStartsAt` (the people on the event who did
   not decline that date get the existing cancellation notice, deduplicated per occurrence).
   Exceptions live in `messaging_event_exceptions` (cancelled, moved times, own title /
   location, sequence). Expansion applies them everywhere: lists (a moved occurrence appears
   at its new start, a cancelled one is listed with `cancelled: true`), `nextOccurrence` and
   reminders (cancelled ones skipped, moved ones at their new start, none for a date the
   person declined), `upcomingOccurrences`, ICS and `seriesEndsAt` (a moved last occurrence
   extends it). An occurrence back to its series' values has no exception. Changing the
   series' timing (start, end, zone, all day, recurrence) removes its exceptions and
   per-occurrence answers, which name original starts the new series may not have; other
   series edits keep them. A single (non-repeating) event is changed as a whole
   (`400 EVENT_NOT_RECURRING`).
7. **Queries.** `GET /v1/messaging/events?view=` returns OCCURRENCES ordered by start (`PAST`
   newest first) with an opaque keyset `cursor` and `limit` (1-100, default 30):
   `UPCOMING` (not yet ended), `TODAY` (overlapping the caller's day: the client sends its local
   day as `from` / `to`, since the relay forwards at most 8 query keys; without them the UTC day), `PAST` (ended),
   `MINE` (organizer or co-organizer, not yet ended), `INVITATIONS` (invited or a conversation
   member, no answer yet, active, not organizer), `ACCEPTED` (`GOING`, not yet ended). `from`
   / `to` (at most 92 days apart) replace the time window for the month calendar. Filters:
   `conversationId`, `type`, `q` (prefix search over title, description and location,
   PostgreSQL full text, `simple` configuration). Indexes cover the organizer, the
   conversation, the series end, the people's principal and the search vector.
8. **Reminders and notices.** Each person sets their own reminders (`minutesBefore`, at most 5,
   0 to 40320). A reminder keeps its next fire time (`next_fire_at`), recomputed on every
   change of the event; a worker fires due reminders (at most 15 minutes late, else the
   occurrence is skipped) and advances them. Invitations, cancellations and reminders are
   written to `messaging_event_notices` and relayed to the Notification Service exactly like
   status notices (ids only, addressed to the recipient's CF Meet account, `SKIPPED` when the
   recipient can no longer see the event or answered `NOT_GOING`), only with
   `MESSAGING_EVENT_NOTICES=on`. The catalogue types `messaging.event.invited`,
   `messaging.event.cancelled` and `messaging.event.reminder` are registered in the
   Notification Service with their routing rows seeded **OFF** (see Activation).
9. **ICS.** `GET /v1/messaging/events/{eventId}/ics` (one event) and
   `GET /v1/messaging/events/calendar` (the caller's events: not ended, or ended in the last 90
   days, at most 500) return `{filename, contentType, content}`: the relay carries JSON only,
   and the client saves `content` as a `.ics` file. RFC 5545: CRLF, folded lines, escaped
   text, `TZID` local times (UTC as `Z`), `VALUE=DATE` for all-day events, `RRULE`, `EXDATE`
   per cancelled occurrence, one further `VEVENT` with the series' `UID` and a
   `RECURRENCE-ID` per moved, retitled or relocated occurrence, `SEQUENCE` (bumped on every
   edit, of the series or of one occurrence), `STATUS:CANCELLED`, `URL` /
   `X-CFMEET-MEETING-ID` for the meeting.
   No names, e-mail addresses or principal ids are exported.
10. **Cover images** use the ADR 0069 decision 5 media store with purpose `EVENT` (images only,
    8 MiB): `…/events/media/**`, readable by whoever can see an event using it; unused covers
    are removed by the media sweep after 24 hours; a deleted event's cover at once. The
    `EVENT` purpose is added to the media table's check by the events migration (the
    previous image never selects it, and its sweep never removes a completed `EVENT` upload).
11. **Idempotency and limits.** Creation takes an optional `Idempotency-Key`
    (`messaging_idempotency_keys`, 24 hours, the acting principal in the digest). Limits per
    person: 60 created per hour, 120 writes per minute, 120 reads per minute, 500 organized
    events not yet ended.

## API

All under `/v1/messaging/events`, acting principal required; reads `messages.read`, writes
`messages.send`.

| Operation | Route | Body / query |
|---|---|---|
| `createEvent` | `POST /events` (`Idempotency-Key`) | `EventCreateRequest` → `201 Event` (`200` replay) |
| `listEvents` | `GET /events` | `view`, `from`, `to`, `conversationId`, `q`, `type`, `limit`, `cursor` → `EventPage` |
| `exportEventCalendar` | `GET /events/calendar` | → `EventCalendarFile` |
| `getEvent` | `GET /events/{eventId}` | → `Event` (with `upcomingOccurrences`) |
| `updateEvent` | `PATCH /events/{eventId}` | `EventUpdateRequest` (`occurrenceStartsAt`: one occurrence) → `Event` |
| `deleteEvent` | `DELETE /events/{eventId}` | → `EventDeleted` |
| `cancelEvent` | `POST /events/{eventId}/cancel` | `{reason?, occurrenceStartsAt?}` → `Event` |
| `respondToEvent` | `PUT /events/{eventId}/rsvp` | `{response, occurrenceStartsAt?}` → `Event` |
| `listEventAttendees` | `GET /events/{eventId}/attendees` | → `EventAttendees` |
| `inviteToEvent` | `POST /events/{eventId}/invitations` | `{principalIds}` → `EventAttendees` |
| `removeEventInvitee` | `DELETE /events/{eventId}/invitations/{principalId}` | → `EventAttendees` |
| `setEventReminders` | `PUT /events/{eventId}/reminders` | `{minutesBefore}` → `EventReminders` |
| `exportEvent` | `GET /events/{eventId}/ics` | → `EventCalendarFile` |
| cover media | `POST /events/media`, `GET` / `DELETE /events/media/{mediaId}`, `POST …/parts/{part}`, `POST …/complete`, `POST …/download-grants` | as status media (images only) |

`EventCreateRequest`: `scope` (`PERSONAL` / `CONVERSATION` / `ORGANIZATION` / `COMMUNITY`, with
`communityId` for `COMMUNITY`, `organizationId` for `ORGANIZATION`),
`conversationId` (CONVERSATION), `title` (1-200), `description` (≤ 5000), `location` (≤ 500),
`type` (`ONLINE` / `PHYSICAL` / `CALL`), `meetingId` (≤ 64, `[A-Za-z0-9_-]`), `meetingUrl`
(`https`, ≤ 2048; ONLINE needs `meetingId` or `meetingUrl`), `coverMediaId`, `startsAt`,
`endsAt` (after the start, at most 31 days later, not in the past for a single event),
`timeZone` (IANA, default `UTC`), `allDay`, `recurrence` (`frequency`, `interval`, `count`,
`until` `YYYY-MM-DD`, `byDay` `["MO", …]`), `coOrganizerPrincipalIds` (≤ 10),
`inviteePrincipalIds` (≤ 500), `remindersMinutesBefore` (the organizer's own, ≤ 5).
`EventUpdateRequest`: the same fields except `scope`, `conversationId`, invitees and reminders
(`null` clears an optional field), plus `version` (`409 VERSION_CONFLICT` when stale).

`EventAttendees`: `eventId`, `counts`, `attendees` (`principalId`, `role`, `response`,
`respondedAt`). `EventReminders`: `eventId`, `minutesBefore`. `EventDeleted`: `eventId`,
`deleted`. The inbox action of the three notices is `OPEN_EVENT` (subject kind `EVENT`, catalogue
#43-#45; the web opens `/dashboard/events/{eventId}`).

`Event`: `eventId`, `scope`, `conversationId`, `communityId`, `organizationId`, `title`,
`description`, `location`, `type`,
`meetingId`, `meetingUrl`, `coverMediaId`, `startsAt`, `endsAt`, `timeZone`, `allDay`,
`recurrence`, `rrule`, `seriesEndsAt`, `state` (`ACTIVE` / `CANCELLED`), `cancelledAt`,
`cancelReason`, `organizerPrincipalId`, `coOrganizerPrincipalIds`, `myRole`, `myResponse`,
`myReminders`, `counts` (`going`, `maybe`, `notGoing`, `awaiting`), `canEdit`, `canDelete`,
`version`, `createdAt`, `updatedAt`, `nextOccurrence` and, on `getEvent`,
`upcomingOccurrences` (at most 10). An occurrence (`EventOccurrence`, and each page item)
carries `startsAt`, `endsAt`, `occurrenceStartsAt`, `cancelled`, `modified`, its own `title`
/ `location` (null: the series'), `cancelReason` and the caller's `myResponse` for it.
`CalendarEventPage`: `items` (`{startsAt, endsAt, event, …occurrence}`), `nextCursor`.

## Activation (release steps, all off by default)

1. Deploy (the migration runs with the release; nothing is notified).
2. Notification Service: set the routing rows `MESSAGING_EVENTS` / `IN_APP` and `PUSH` to
   enabled for `messaging.event.invited`, `messaging.event.cancelled` and
   `messaging.event.reminder` (seeded OFF by `m20261218_000001_messaging_event_notices`).
3. Messaging: `MESSAGING_EVENT_NOTICES=on` (needs `CF_NOTIFICATIONS_BASE_URL`), restart.
   Until then invitations, cancellations and reminders are shown in the app only (the
   dashboard's Invitations view, the event page) and nothing is written to the outbox.
4. Organization events: the coordinated release operation `activate-organization-events`
   grants `organization.read` to `cfmeet.messaging` in the Organizations trust bundle
   (merged; nothing dropped) and sets Messaging's `CF_ORGANIZATIONS_BASE_URL` to the
   Organizations private TLS URL. Until then creating an organization event is `422
   EVENT_SCOPE_NOT_AVAILABLE` and nothing else changes.

## Known limitations

* Event text is stored server-side and readable by the server; nothing is labelled end-to-end
  encrypted.
* Organization events take no invitees (every member sees them); their counts don't know the
  organization's size, so "awaiting" counts co-organizers only.
* An occurrence can't move before the series' first occurrence, and a location set for the
  series can't be removed for one occurrence (only replaced). Counts are the series'
  answers; per-occurrence answers show as the caller's own `myResponse` of an occurrence.
* Rolling back to an image that knows only `m20261218_000046_events` needs
  `m20261223_000051_event_exceptions` reverted first (the image fails closed on an applied
  migration it doesn't know).
* Deleting an event sends no notice (cancel first to tell people).
* No realtime push of event changes (clients refresh); the Messaging WebSocket's
  per-principal events are the natural later channel.
