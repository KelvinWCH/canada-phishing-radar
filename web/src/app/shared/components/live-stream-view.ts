import type { LiveActivityFile, MinuteCount } from '../models/site-data.models';
import { formatExactCount } from '../formats/number-format';
import {
  formatDateTime,
  formatSecondsAgo,
  formatTimeOfDay,
  parseUtc,
} from '../formats/time-format';
import type {
  LiveStreamInput,
  LiveStreamView,
  LiveStatus,
  LiveMinuteSlot,
  LiveHeadline,
  LiveMedian,
  LiveSightingRow,
} from '../models/live-stream-view.models';
import type { ChartTable } from '../models/chart-card.models';
import {
  LIVE_MINUTE_SLOT_COUNT,
  LIVE_STALE_AFTER_MILLISECONDS,
  MAX_LIVE_SIGHTING_ROWS,
} from '../constants/live-stream-view.constants';
import { MATCH_KIND_LABELS } from '../constants/contract-labels.constants';

const MILLISECONDS_PER_MINUTE = 60_000;
const MIN_ESTIMATE_MILLISECONDS = 10_000;
const MIN_MEDIAN_MINUTES = 3;
const AXIS_STEPS: readonly number[] = [1, 2, 2.5, 5, 10];
const AXIS_FORMAT = new Intl.NumberFormat('en-CA', {
  notation: 'compact',
  maximumFractionDigits: 1,
});

export function buildLiveStreamView(input: LiveStreamInput): LiveStreamView {
  const { latest, previous, now } = input;
  const status = describeLiveStatus(latest, input.hasPolled, now);
  if (latest === null) {
    return { status, activity: null };
  }
  const isPaused = status.kind === 'paused';
  const minutes = [...latest.finished_minutes, latest.current_minute];
  const axisMax = chooseAxisMax(Math.max(...minutes.map((minute) => minute.certificates)));
  const currentStart = startOf(latest.current_minute);
  return {
    status,
    activity: {
      headline: buildHeadline(latest, isPaused),
      slots: buildMinuteSlots(latest, previous, axisMax),
      shiftMinutes:
        previous === null ? 0 : minutesBetween(startOf(previous.current_minute), currentStart),
      axisTicks: [0.5, 1].map((share) => ({
        text: AXIS_FORMAT.format(axisMax * share),
        heightRatio: share,
      })),
      median: buildMedian(latest.finished_minutes, axisMax),
      startLabel: formatTimeOfDay(slotStart(currentStart, 0)),
      middleLabel: formatTimeOfDay(slotStart(currentStart, LIVE_MINUTE_SLOT_COUNT / 2)),
      chartLabel: describeChart(latest, isPaused),
      table: buildMinuteTable(latest),
      sightings: buildSightingRows(latest, previous, input.publishedIds, now),
    },
  };
}

/** Live while the file is under two minutes old; paused when it is older, missing or invalid. */
export function describeLiveStatus(
  latest: LiveActivityFile | null,
  hasPolled: boolean,
  now: string,
): LiveStatus {
  if (latest === null) {
    return hasPolled
      ? { kind: 'paused', text: 'Stream paused' }
      : { kind: 'connecting', text: 'Connecting' };
  }
  if (isStale(latest, now)) {
    return {
      kind: 'paused',
      text: `Stream paused since ${formatPauseTime(latest.generated_at, now)}`,
    };
  }
  return { kind: 'live', text: `Live · updated ${formatSecondsAgo(latest.generated_at, now)}` };
}

export function isStale(latest: LiveActivityFile, now: string): boolean {
  return (
    parseUtc(now).getTime() - parseUtc(latest.generated_at).getTime() >
    LIVE_STALE_AFTER_MILLISECONDS
  );
}

/**
 * The top of the value axis: 1, 2, 2.5 or 5 times a power of ten, at or above the largest count.
 */
export function chooseAxisMax(largestCount: number): number {
  if (largestCount <= 10) {
    return 10;
  }
  const magnitude = 10 ** Math.floor(Math.log10(largestCount));
  const step = AXIS_STEPS.find((candidate) => candidate * magnitude >= largestCount) ?? 10;
  return step * magnitude;
}

/** The middle value, or the mean of the middle two; null for no values. */
export function medianOf(values: readonly number[]): number | null {
  const sorted = [...values].sort((first, second) => first - second);
  const middle = Math.floor(sorted.length / 2);
  if (sorted.length === 0) {
    return null;
  }
  return sorted.length % 2 === 1
    ? (sorted[middle] ?? 0)
    : ((sorted[middle - 1] ?? 0) + (sorted[middle] ?? 0)) / 2;
}

/**
 * The finished minutes' median as a line across the bars, so a busy or quiet minute reads against a
 * typical one.
 */
export function buildMedian(
  finishedMinutes: readonly MinuteCount[],
  axisMax: number,
): LiveMedian | null {
  const median =
    finishedMinutes.length >= MIN_MEDIAN_MINUTES
      ? medianOf(finishedMinutes.map((minute) => minute.certificates))
      : null;
  if (median === null || axisMax <= 0) {
    return null;
  }
  return {
    heightRatio: Math.min(1, median / axisMax),
    text: formatExactCount(Math.round(median)),
  };
}

/**
 * The bars, placed by minute from the current one: minutes the file does not cover (before the
 * watcher started) get no bar.
 */
export function buildMinuteSlots(
  latest: LiveActivityFile,
  previous: LiveActivityFile | null,
  axisMax: number,
): LiveMinuteSlot[] {
  const currentStart = startOf(latest.current_minute);
  const slots: LiveMinuteSlot[] = [];
  if (previous !== null && minutesBetween(startOf(previous.current_minute), currentStart) === 1) {
    const leaving = previous.finished_minutes.find(
      (minute) => minutesBetween(startOf(minute), currentStart) === LIVE_MINUTE_SLOT_COUNT,
    );
    if (leaving) {
      slots.push(buildSlot(leaving, -1, axisMax, false));
    }
  }
  for (const minute of latest.finished_minutes) {
    const position = LIVE_MINUTE_SLOT_COUNT - 1 - minutesBetween(startOf(minute), currentStart);
    if (position >= 0 && position < LIVE_MINUTE_SLOT_COUNT - 1) {
      slots.push(buildSlot(minute, position, axisMax, false));
    }
  }
  slots.push(buildSlot(latest.current_minute, LIVE_MINUTE_SLOT_COUNT - 1, axisMax, true));
  return slots;
}

function buildSlot(
  minute: MinuteCount,
  position: number,
  axisMax: number,
  isCurrent: boolean,
): LiveMinuteSlot {
  const time = `${formatTimeOfDay(minute.minute_start)} UTC`;
  const certificates = `${formatExactCount(minute.certificates)} certificates`;
  const lookalikes =
    minute.candidate_certificates > 0
      ? `, ${formatExactCount(minute.candidate_certificates)} with a lookalike`
      : '';
  return {
    minuteStart: new Date(startOf(minute)).toISOString(),
    position,
    certificates: minute.certificates,
    heightRatio: Math.min(1, minute.certificates / axisMax),
    isCurrent,
    tooltip: isCurrent
      ? `${time}, so far: ${certificates}${lookalikes}`
      : `${time}: ${certificates}${lookalikes}`,
  };
}

/**
 * The hour's total with the current minute so far, and the rate a minute: the finished minutes'
 * average, or, before any minute has finished, "about" what the current one is on course for.
 */
export function buildHeadline(latest: LiveActivityFile, isPaused: boolean): LiveHeadline {
  const finished = latest.finished_minutes;
  const finishedTotal = finished.reduce((total, minute) => total + minute.certificates, 0);
  const total = finishedTotal + latest.current_minute.certificates;
  const firstMinute = finished[0] ?? latest.current_minute;
  const caption = isPaused
    ? 'certificates in the hour before the pause'
    : finished.length >= LIVE_MINUTE_SLOT_COUNT - 1
      ? 'certificates in the last hour'
      : `certificates since ${formatTimeOfDay(firstMinute.minute_start)} UTC`;
  if (finished.length > 0) {
    return {
      totalText: formatExactCount(total),
      totalCaption: caption,
      rateText: formatExactCount(Math.round(finishedTotal / finished.length)),
      isRateEstimate: false,
    };
  }
  const elapsed = parseUtc(latest.generated_at).getTime() - startOf(latest.current_minute);
  return {
    totalText: formatExactCount(total),
    totalCaption: caption,
    rateText:
      elapsed >= MIN_ESTIMATE_MILLISECONDS
        ? formatExactCount(
            Math.round((latest.current_minute.certificates / elapsed) * MILLISECONDS_PER_MINUTE),
          )
        : null,
    isRateEstimate: true,
  };
}

/** The newest lookalikes, newest first. */
export function buildSightingRows(
  latest: LiveActivityFile,
  previous: LiveActivityFile | null,
  publishedIds: ReadonlySet<string> | null,
  now: string,
): LiveSightingRow[] {
  const previousIds = new Set(previous?.newest_sightings.map((sighting) => sighting.candidate_id));
  return latest.newest_sightings.slice(0, MAX_LIVE_SIGHTING_ROWS).map((sighting) => {
    const isPublished = publishedIds?.has(sighting.candidate_id) ?? false;
    return {
      candidateId: sighting.candidate_id,
      displayDomainName: sighting.display_domain_name,
      brandDisplayName: sighting.brand_display_name,
      matchKindLabel: MATCH_KIND_LABELS[sighting.match_kind],
      seenAgo: formatSecondsAgo(sighting.seen_at, now),
      seenAtText: formatDateTime(sighting.seen_at),
      isPublished,
      isAwaitingPublication: publishedIds !== null && !isPublished,
      isNew: previous !== null && !previousIds.has(sighting.candidate_id),
    };
  });
}

/** The table view: every minute the file covers, newest first. */
export function buildMinuteTable(latest: LiveActivityFile): ChartTable {
  const current = latest.current_minute;
  return {
    columns: ['Minute (UTC)', 'Certificates', 'With a lookalike'],
    rows: [
      [
        `${formatTimeOfDay(current.minute_start)} so far`,
        formatExactCount(current.certificates),
        formatExactCount(current.candidate_certificates),
      ],
      ...[...latest.finished_minutes]
        .reverse()
        .map((minute) => [
          formatTimeOfDay(minute.minute_start),
          formatExactCount(minute.certificates),
          formatExactCount(minute.candidate_certificates),
        ]),
    ],
    numericColumns: [1, 2],
  };
}

function describeChart(latest: LiveActivityFile, isPaused: boolean): string {
  const current = `${formatExactCount(latest.current_minute.certificates)} so far in the current minute`;
  const counts = latest.finished_minutes.map((minute) => minute.certificates);
  const period = isPaused ? 'in the hour before the stream paused' : 'over the last hour';
  if (counts.length === 0) {
    return `Certificates per minute ${period}: ${current}.`;
  }
  const lowest = formatExactCount(Math.min(...counts));
  const highest = formatExactCount(Math.max(...counts));
  return `Certificates per minute ${period}: between ${lowest} and ${highest} a minute, and ${current}.`;
}

function formatPauseTime(generatedAt: string, now: string): string {
  const isToday =
    parseUtc(generatedAt).toISOString().slice(0, 10) === parseUtc(now).toISOString().slice(0, 10);
  return isToday ? `${formatTimeOfDay(generatedAt)} UTC` : formatDateTime(generatedAt);
}

function startOf(minute: MinuteCount): number {
  return parseUtc(minute.minute_start).getTime();
}

function slotStart(currentStart: number, position: number): string {
  return new Date(
    currentStart - (LIVE_MINUTE_SLOT_COUNT - 1 - position) * MILLISECONDS_PER_MINUTE,
  ).toISOString();
}

function minutesBetween(earlier: number, later: number): number {
  return Math.round((later - earlier) / MILLISECONDS_PER_MINUTE);
}
