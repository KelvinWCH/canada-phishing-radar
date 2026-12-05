import type { LiveActivityFile } from './site-data.models';
import type { ChartTable } from './chart-card.models';

export interface LiveStatus {
  readonly kind: LiveStatusKind;
  readonly text: string;
}

/** One minute's bar. */
export interface LiveMinuteSlot {
  readonly minuteStart: string;
  readonly position: number;
  readonly certificates: number;
  readonly heightRatio: number;
  readonly isCurrent: boolean;
  readonly tooltip: string;
}

/** A labelled line across the plot. */
export interface LiveAxisTick {
  readonly text: string;
  readonly heightRatio: number;
}

/** The finished minutes' median as a dotted line across the bars. */
export interface LiveMedian {
  readonly heightRatio: number;
  readonly text: string;
}

/** The figures above the chart. */
export interface LiveHeadline {
  readonly totalText: string;
  readonly totalCaption: string;
  readonly rateText: string | null;
  readonly isRateEstimate: boolean;
}

/** One row of the newest lookalikes. */
export interface LiveSightingRow {
  readonly candidateId: string;
  readonly displayDomainName: string;
  readonly brandDisplayName: string;
  readonly matchKindLabel: string;
  readonly seenAgo: string;
  readonly seenAtText: string;
  readonly isPublished: boolean;
  readonly isAwaitingPublication: boolean;
  readonly isNew: boolean;
}

/** Everything the live view shows of one file. */
export interface LiveActivityView {
  readonly headline: LiveHeadline;
  readonly slots: readonly LiveMinuteSlot[];
  readonly shiftMinutes: number;
  readonly axisTicks: readonly LiveAxisTick[];
  readonly median: LiveMedian | null;
  readonly startLabel: string;
  readonly middleLabel: string;
  readonly chartLabel: string;
  readonly table: ChartTable;
  readonly sightings: readonly LiveSightingRow[];
}

export interface LiveStreamView {
  readonly status: LiveStatus;
  readonly activity: LiveActivityView | null;
}

export interface LiveStreamInput {
  readonly latest: LiveActivityFile | null;
  readonly previous: LiveActivityFile | null;
  readonly hasPolled: boolean;
  readonly now: string;
  readonly publishedIds: ReadonlySet<string> | null;
}

export type LiveStatusKind = 'connecting' | 'live' | 'paused';
