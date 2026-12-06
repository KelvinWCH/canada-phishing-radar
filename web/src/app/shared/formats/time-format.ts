const LOCALE = 'en-CA';
const MILLISECONDS_PER_SECOND = 1_000;
const MILLISECONDS_PER_MINUTE = 60_000;
const MILLISECONDS_PER_HOUR = 3_600_000;
const MILLISECONDS_PER_DAY = 86_400_000;

const DATE_FORMAT = new Intl.DateTimeFormat(LOCALE, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  timeZone: 'UTC',
});
const SHORT_DATE_FORMAT = new Intl.DateTimeFormat(LOCALE, {
  month: 'short',
  day: 'numeric',
  timeZone: 'UTC',
});
const DATE_TIME_FORMAT = new Intl.DateTimeFormat(LOCALE, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
  timeZone: 'UTC',
});
const TIME_OF_DAY_FORMAT = new Intl.DateTimeFormat(LOCALE, {
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
  timeZone: 'UTC',
});

/** Parses a contract Timestamp ("2026-12-09T05:00:00Z") or DateText ("2026-12-09") as UTC. */
export function parseUtc(value: string): Date {
  return new Date(value.length === 10 ? `${value}T00:00:00Z` : value);
}

/** Formats a date such as "Dec 9, 2026". */
export function formatDate(value: string): string {
  return DATE_FORMAT.format(parseUtc(value));
}

/** Formats a short date such as "Dec 9", for chart axes. */
export function formatShortDate(value: string): string {
  return SHORT_DATE_FORMAT.format(parseUtc(value));
}

/** Formats a full UTC time such as "Dec 9, 2026, 05:00 UTC", for tooltips. */
export function formatDateTime(value: string): string {
  return `${DATE_TIME_FORMAT.format(parseUtc(value))} UTC`;
}

/** Formats the UTC time of day such as "05:11", for minutes on a live chart. */
export function formatTimeOfDay(value: string): string {
  return TIME_OF_DAY_FORMAT.format(parseUtc(value));
}

/**
 * Formats how long ago a time was to the second while under a minute ("8 s ago"), for live figures,
 * and as `formatTimeAgo` after that.
 */
export function formatSecondsAgo(value: string, reference: string): string {
  const elapsed = parseUtc(reference).getTime() - parseUtc(value).getTime();
  if (elapsed < MILLISECONDS_PER_SECOND) {
    return 'just now';
  }
  if (elapsed < MILLISECONDS_PER_MINUTE) {
    return `${Math.floor(elapsed / MILLISECONDS_PER_SECOND).toString()} s ago`;
  }
  return formatTimeAgo(value, reference);
}

/** Formats how long ago a time was, relative to a reference time: "5 min ago", "3 d ago". */
export function formatTimeAgo(value: string, reference: string): string {
  const elapsed = parseUtc(reference).getTime() - parseUtc(value).getTime();
  if (elapsed < MILLISECONDS_PER_MINUTE) {
    return 'just now';
  }
  if (elapsed < MILLISECONDS_PER_HOUR) {
    return `${Math.floor(elapsed / MILLISECONDS_PER_MINUTE).toString()} min ago`;
  }
  if (elapsed < MILLISECONDS_PER_DAY) {
    return `${Math.floor(elapsed / MILLISECONDS_PER_HOUR).toString()} h ago`;
  }
  return `${Math.floor(elapsed / MILLISECONDS_PER_DAY).toString()} d ago`;
}

/** Whole days between two times (reference minus value), never negative. */
export function daysBetween(value: string, reference: string): number {
  const elapsed = parseUtc(reference).getTime() - parseUtc(value).getTime();
  return Math.max(0, Math.floor(elapsed / MILLISECONDS_PER_DAY));
}

const DAYS_PER_MONTH = 30.44;
const DAYS_PER_YEAR = 365.25;

function formatCountAgo(count: number, unit: string): string {
  return `${count.toString()} ${unit}${count === 1 ? '' : 's'} ago`;
}

function formatDayCountInWords(days: number): string {
  if (days <= 0) {
    return 'today';
  }
  if (days === 1) {
    return 'yesterday';
  }
  if (days < 60) {
    return formatCountAgo(days, 'day');
  }
  if (days < 2 * DAYS_PER_YEAR) {
    return formatCountAgo(Math.floor(days / DAYS_PER_MONTH), 'month');
  }
  return formatCountAgo(Math.floor(days / DAYS_PER_YEAR), 'year');
}

/**
 * How long ago a day was, in words for a sentence ("Registered 9 days ago"), counting calendar days
 * in UTC from the reference time's day.
 */
export function formatDaysAgoInWords(date: string, reference: string): string {
  const days = Math.round(
    (parseUtc(reference.slice(0, 10)).getTime() - parseUtc(date.slice(0, 10)).getTime()) /
      MILLISECONDS_PER_DAY,
  );
  return formatDayCountInWords(days);
}

/**
 * How long ago a time was, in words for a sentence ("certificate issued 5 hours ago"): minutes,
 * then hours, then days, months and years.
 */
export function formatTimeAgoInWords(value: string, reference: string): string {
  const elapsed = parseUtc(reference).getTime() - parseUtc(value).getTime();
  if (elapsed < MILLISECONDS_PER_MINUTE) {
    return 'just now';
  }
  if (elapsed < MILLISECONDS_PER_HOUR) {
    return formatCountAgo(Math.floor(elapsed / MILLISECONDS_PER_MINUTE), 'minute');
  }
  if (elapsed < MILLISECONDS_PER_DAY) {
    return formatCountAgo(Math.floor(elapsed / MILLISECONDS_PER_HOUR), 'hour');
  }
  const days = Math.floor(elapsed / MILLISECONDS_PER_DAY);
  return days === 1 ? '1 day ago' : formatDayCountInWords(days);
}

/** The DateText of each of the `dayCount` days ending on the reference time's day, oldest first. */
export function lastDays(reference: string, dayCount: number): string[] {
  const end = parseUtc(reference.slice(0, 10)).getTime();
  return Array.from({ length: dayCount }, (_unused, index) =>
    new Date(end - (dayCount - 1 - index) * MILLISECONDS_PER_DAY).toISOString().slice(0, 10),
  );
}
