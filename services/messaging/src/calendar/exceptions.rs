//! Single occurrences of a repeating event (ADR 0071 decision 6, amended): an occurrence
//! is named by its ORIGINAL start (the iCalendar `RECURRENCE-ID`) and may be cancelled,
//! moved (new start and end) or given its own title / location
//! (`messaging_event_exceptions`); a person's answer for one occurrence overrides their
//! series answer for that date (`messaging_event_occurrence_responses`).
//!
//! Expansion here applies the exceptions to the series' original occurrences: a moved
//! occurrence leaves its original place and appears at its new start (so the original
//! occurrences stay in order and a moved one is merged in), a cancelled one is kept with
//! its flag (lists show it as cancelled; reminders, the next occurrence and ICS skip it).
//! Changing the series' timing removes its exceptions (they name original starts the new
//! series may not have).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, FromQueryResult};
use uuid::Uuid;

use super::recurrence::Series;
use crate::{db, error::Result};

#[derive(Debug, Clone, FromQueryResult)]
pub struct ExceptionRow {
    pub event_id: Uuid,
    pub occurrence_at: DateTime<Utc>,
    pub cancelled: bool,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub title: Option<String>,
    pub location: Option<String>,
    pub cancel_reason: Option<String>,
    pub sequence: i32,
    pub updated_at: DateTime<Utc>,
}

impl ExceptionRow {
    pub fn moved(&self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        self.starts_at.zip(self.ends_at)
    }
}

const COLUMNS: &str =
    "event_id, occurrence_at, cancelled, starts_at, ends_at, title, location, cancel_reason, \
    sequence, updated_at";

/// One event's exceptions by original start.
pub type Exceptions = HashMap<DateTime<Utc>, ExceptionRow>;

/// The exceptions of `events`, by event.
pub async fn load_many<C: ConnectionTrait>(
    db: &C,
    events: &[Uuid],
) -> Result<HashMap<Uuid, Exceptions>> {
    let mut out: HashMap<Uuid, Exceptions> = HashMap::new();
    if events.is_empty() {
        return Ok(out);
    }
    let rows: Vec<ExceptionRow> = db::all(
        db,
        &format!(
            "SELECT {COLUMNS} FROM messaging_event_exceptions WHERE event_id = ANY($1) ORDER BY event_id, occurrence_at"
        ),
        vec![events.to_vec().into()],
    )
    .await?;
    for r in rows {
        out.entry(r.event_id)
            .or_default()
            .insert(r.occurrence_at, r);
    }
    Ok(out)
}

/// The exceptions of one event.
pub async fn load<C: ConnectionTrait>(db: &C, event: Uuid) -> Result<Exceptions> {
    Ok(load_many(db, &[event])
        .await?
        .remove(&event)
        .unwrap_or_default())
}

#[derive(FromQueryResult)]
struct ResponseRow {
    event_id: Uuid,
    occurrence_at: DateTime<Utc>,
    response: String,
}

/// `who`'s per-occurrence answers on `events`: (event, original start) → response.
pub async fn responses_of<C: ConnectionTrait>(
    db: &C,
    events: &[Uuid],
    who: Uuid,
) -> Result<HashMap<(Uuid, DateTime<Utc>), String>> {
    if events.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<ResponseRow> = db::all(
        db,
        "SELECT event_id, occurrence_at, response FROM messaging_event_occurrence_responses \
          WHERE event_id = ANY($1) AND principal_id = $2",
        vec![events.to_vec().into(), who.into()],
    )
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ((r.event_id, r.occurrence_at), r.response))
        .collect())
}

/// One occurrence as shown: where it is now and how it differs from its series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occurrence {
    /// The original start (names the occurrence).
    pub original: DateTime<Utc>,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub cancelled: bool,
    /// Moved, retitled or relocated.
    pub modified: bool,
    pub title: Option<String>,
    pub location: Option<String>,
    pub cancel_reason: Option<String>,
}

impl Occurrence {
    pub fn plain(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        Occurrence {
            original: start,
            start,
            end,
            cancelled: false,
            modified: false,
            title: None,
            location: None,
            cancel_reason: None,
        }
    }

    fn of(x: &ExceptionRow, original_end: DateTime<Utc>) -> Self {
        let (start, end) = x.moved().unwrap_or((x.occurrence_at, original_end));
        Occurrence {
            original: x.occurrence_at,
            start,
            end,
            cancelled: x.cancelled,
            modified: x.moved().is_some() || x.title.is_some() || x.location.is_some(),
            title: x.title.clone(),
            location: x.location.clone(),
            cancel_reason: x.cancel_reason.clone(),
        }
    }
}

/// A series with its exceptions.
pub struct Expanded<'a> {
    pub series: &'a Series,
    pub exceptions: &'a Exceptions,
}

impl<'a> Expanded<'a> {
    pub fn new(series: &'a Series, exceptions: &'a Exceptions) -> Self {
        Expanded { series, exceptions }
    }

    fn apply(&self, (s, e): (DateTime<Utc>, DateTime<Utc>)) -> Occurrence {
        match self.exceptions.get(&s) {
            Some(x) => Occurrence::of(x, e),
            None => Occurrence::plain(s, e),
        }
    }

    /// The original occurrences that stay in place, in order, with their exception applied.
    fn in_place(&self) -> impl Iterator<Item = Occurrence> + '_ {
        self.series
            .occurrences()
            .filter(|(s, _)| self.exceptions.get(s).is_none_or(|x| x.moved().is_none()))
            .map(|o| self.apply(o))
    }

    /// The moved occurrences (in no particular order).
    fn moved(&self) -> impl Iterator<Item = Occurrence> + '_ {
        self.exceptions.values().filter_map(|x| {
            let (_, original_end) = self.original(x.occurrence_at)?;
            x.moved().map(|_| Occurrence::of(x, original_end))
        })
    }

    /// The original (start, end) of the occurrence starting at `original`, if the series has
    /// one (moved exceptions keep their original end only through this).
    pub fn original(&self, original: DateTime<Utc>) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        self.series
            .occurrences()
            .take_while(|(s, _)| *s <= original)
            .find(|(s, _)| *s == original)
    }

    /// Whether `original` is an original start of the series.
    pub fn is_original(&self, original: DateTime<Utc>) -> bool {
        self.original(original).is_some()
    }

    /// The occurrence named by `original` (exception applied), if the series has it.
    pub fn named(&self, original: DateTime<Utc>) -> Option<Occurrence> {
        self.original(original).map(|o| self.apply(o))
    }

    /// The first occurrences (by actual start, ascending) whose start passes `start_ok`
    /// (monotonic: once true for a start, true for every later start) and that pass
    /// `keep`, at most `limit`, stopping at starts `>= until`.
    pub fn ascending(
        &self,
        until: DateTime<Utc>,
        start_ok: impl Fn(DateTime<Utc>) -> bool,
        keep: impl Fn(&Occurrence) -> bool,
        limit: usize,
    ) -> Vec<Occurrence> {
        let mut out: Vec<Occurrence> = self
            .in_place()
            .take_while(|o| o.start < until)
            .filter(|o| start_ok(o.start) && keep(o))
            .take(limit)
            .collect();
        out.extend(
            self.moved()
                .filter(|o| o.start < until && start_ok(o.start) && keep(o)),
        );
        out.sort_by_key(|o| o.start);
        out.truncate(limit);
        out
    }

    /// The last `limit` occurrences (by actual start, newest first) starting at most at
    /// `upper` that pass `keep`.
    pub fn descending(
        &self,
        upper: DateTime<Utc>,
        keep: impl Fn(&Occurrence) -> bool,
        limit: usize,
    ) -> Vec<Occurrence> {
        let mut ring: std::collections::VecDeque<Occurrence> = std::collections::VecDeque::new();
        for o in self.in_place().take_while(|o| o.start <= upper) {
            if keep(&o) {
                ring.push_back(o);
                if ring.len() > limit {
                    ring.pop_front();
                }
            }
        }
        let mut out: Vec<Occurrence> = ring.into_iter().collect();
        out.extend(self.moved().filter(|o| o.start <= upper && keep(o)));
        out.sort_by_key(|o| std::cmp::Reverse(o.start));
        out.truncate(limit);
        out
    }

    /// The first occurrence not cancelled and not yet ended at `now`.
    pub fn next_after(&self, now: DateTime<Utc>) -> Option<Occurrence> {
        // An occurrence ends after `now` iff it starts after `now - longest span`; scan
        // starts without a bound and keep the first that has not ended.
        let in_place = self.in_place().find(|o| !o.cancelled && o.end > now);
        let moved = self
            .moved()
            .filter(|o| !o.cancelled && o.end > now)
            .min_by_key(|o| o.start);
        match (in_place, moved) {
            (Some(a), Some(b)) => Some(if b.start < a.start { b } else { a }),
            (a, b) => a.or(b),
        }
    }

    /// The occurrences not yet ended at `now` (cancelled ones included, flagged), at most
    /// `limit`, by start.
    pub fn upcoming(&self, now: DateTime<Utc>, limit: usize) -> Vec<Occurrence> {
        let mut out: Vec<Occurrence> = self
            .in_place()
            .filter(|o| o.end > now)
            .take(limit)
            .collect();
        out.extend(self.moved().filter(|o| o.end > now));
        out.sort_by_key(|o| o.start);
        out.truncate(limit);
        out
    }

    /// The first occurrence (not cancelled) starting at or after `t`.
    pub fn first_start_from(&self, t: DateTime<Utc>) -> Option<Occurrence> {
        let in_place = self.in_place().find(|o| !o.cancelled && o.start >= t);
        let moved = self
            .moved()
            .filter(|o| !o.cancelled && o.start >= t)
            .min_by_key(|o| o.start);
        match (in_place, moved) {
            (Some(a), Some(b)) => Some(if b.start < a.start { b } else { a }),
            (a, b) => a.or(b),
        }
    }

    /// The occurrence whose actual start is `start`, if any.
    pub fn starting_at(&self, start: DateTime<Utc>) -> Option<Occurrence> {
        if let Some(o) = self.moved().find(|o| o.start == start) {
            return Some(o);
        }
        self.in_place()
            .take_while(|o| o.start <= start)
            .find(|o| o.start == start)
    }

    /// The end of the last occurrence, moved ones included (`None` for an open series).
    pub fn last_end(&self) -> Option<DateTime<Utc>> {
        let base = self.series.last_end()?;
        Some(
            self.exceptions
                .values()
                .filter_map(|x| x.ends_at)
                .fold(base, |a, b| a.max(b)),
        )
    }

    /// Whether another occurrence (than `original`) already starts at `start`.
    pub fn start_taken(&self, start: DateTime<Utc>, original: DateTime<Utc>) -> bool {
        self.starting_at(start)
            .is_some_and(|o| o.original != original)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::recurrence::{Frequency, Recurrence};
    use chrono::Duration;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn weekly(count: u32) -> Series {
        Series {
            start: utc("2026-12-07T09:00:00Z"),
            end: utc("2026-12-07T10:00:00Z"),
            tz: chrono_tz::UTC,
            rule: Some(Recurrence {
                frequency: Frequency::Weekly,
                interval: 1,
                count: Some(count),
                until: None,
                by_day: vec![],
            }),
        }
    }

    fn exception(original: &str) -> ExceptionRow {
        ExceptionRow {
            event_id: Uuid::nil(),
            occurrence_at: utc(original),
            cancelled: false,
            starts_at: None,
            ends_at: None,
            title: None,
            location: None,
            cancel_reason: None,
            sequence: 1,
            updated_at: utc("2026-12-01T00:00:00Z"),
        }
    }

    #[test]
    fn a_moved_occurrence_leaves_its_place_and_is_merged_in_order() {
        let series = weekly(4);
        let mut x = exception("2026-12-14T09:00:00Z");
        // Week 2 moves after week 3.
        x.starts_at = Some(utc("2026-12-22T15:00:00Z"));
        x.ends_at = Some(utc("2026-12-22T16:00:00Z"));
        x.title = Some("Moved".into());
        let mut c = exception("2026-12-28T09:00:00Z");
        c.cancelled = true;
        let exc: Exceptions = [(x.occurrence_at, x), (c.occurrence_at, c)].into();
        let e = Expanded::new(&series, &exc);
        let all = e.ascending(utc("2027-12-31T00:00:00Z"), |_| true, |_| true, 10);
        let starts: Vec<String> = all.iter().map(|o| o.start.to_rfc3339()).collect();
        assert_eq!(
            starts,
            vec![
                "2026-12-07T09:00:00+00:00",
                "2026-12-21T09:00:00+00:00",
                "2026-12-22T15:00:00+00:00",
                "2026-12-28T09:00:00+00:00",
            ]
        );
        assert!(all[2].modified && all[2].title.as_deref() == Some("Moved"));
        assert_eq!(all[2].original, utc("2026-12-14T09:00:00Z"));
        assert!(all[3].cancelled);
        // Newest first, bounded.
        let past = e.descending(utc("2026-12-23T00:00:00Z"), |_| true, 2);
        assert_eq!(past[0].start, utc("2026-12-22T15:00:00Z"));
        assert_eq!(past[1].start, utc("2026-12-21T09:00:00Z"));
        // The next occurrence skips the cancelled one; reminders too.
        let now = utc("2026-12-22T16:30:00Z");
        assert_eq!(e.next_after(now), None);
        assert_eq!(
            e.first_start_from(utc("2026-12-22T00:00:00Z"))
                .unwrap()
                .start,
            utc("2026-12-22T15:00:00Z")
        );
        assert_eq!(
            e.upcoming(now, 10).len(),
            1,
            "the cancelled one is listed, flagged"
        );
        assert!(e.is_original(utc("2026-12-14T09:00:00Z")));
        assert!(!e.is_original(utc("2026-12-14T09:30:00Z")));
        assert!(e.start_taken(utc("2026-12-21T09:00:00Z"), utc("2026-12-14T09:00:00Z")));
        assert!(!e.start_taken(utc("2026-12-22T15:00:00Z"), utc("2026-12-14T09:00:00Z")));
        assert_eq!(e.last_end(), Some(utc("2026-12-28T10:00:00Z")));
    }

    #[test]
    fn moving_the_last_occurrence_later_extends_the_series() {
        let series = weekly(2);
        let mut x = exception("2026-12-14T09:00:00Z");
        x.starts_at = Some(utc("2026-12-20T09:00:00Z"));
        x.ends_at = Some(utc("2026-12-20T09:00:00Z") + Duration::hours(2));
        let exc: Exceptions = [(x.occurrence_at, x)].into();
        let e = Expanded::new(&series, &exc);
        assert_eq!(e.last_end(), Some(utc("2026-12-20T11:00:00Z")));
        assert_eq!(
            e.named(utc("2026-12-14T09:00:00Z")).unwrap().start,
            utc("2026-12-20T09:00:00Z")
        );
    }
}
