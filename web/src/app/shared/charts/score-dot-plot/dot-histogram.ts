import type { RiskLevel, ScoreBucket, Thresholds } from '../../models/site-data.models';
import { formatScore } from '../../formats/number-format';
import type { DotHistogram, AxisTick } from '../../models/dot-histogram.models';
import { CUT_COLUMN_RATIO, MAX_DOTS_PER_COLUMN } from '../../constants/dot-histogram.constants';

const DOT_UNITS: readonly number[] = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000];

/** How many dots a count gets at a unit: rounded, but at least one for any count above zero. */
export function dotCountFor(count: number, unit: number): number {
  return count <= 0 ? 0 : Math.max(1, Math.round(count / unit));
}

/** The smallest unit that keeps a column of this count at or under the cap. */
export function chooseDotUnit(maxCount: number, maxDots = MAX_DOTS_PER_COLUMN): number {
  const unit = DOT_UNITS.find((candidate) => dotCountFor(maxCount, candidate) <= maxDots);
  return unit ?? Math.ceil(maxCount / maxDots);
}

/**
 * The unit for a histogram's dots, and whether its tallest column is cut short: the smallest unit
 * that keeps every column under the cap, unless one column towers over the rest.
 */
export function chooseDotScale(
  counts: readonly number[],
  maxDots = MAX_DOTS_PER_COLUMN,
): { readonly unit: number; readonly isTallestCut: boolean } {
  const [tallest = 0, nextTallest = 0] = [...counts].sort((first, second) => second - first);
  const unitForAll = chooseDotUnit(tallest, maxDots);
  const unitForRest = chooseDotUnit(nextTallest, maxDots);
  const isTallestCut =
    unitForRest < unitForAll && dotCountFor(tallest, unitForRest) > maxDots * CUT_COLUMN_RATIO;
  return { unit: isTallestCut ? unitForRest : unitForAll, isTallestCut };
}

/** The level a score falls in for the given thresholds. */
export function levelForScore(score: number, thresholds: Thresholds | null): RiskLevel | null {
  if (thresholds === null) {
    return null;
  }
  if (score >= thresholds.high) {
    return 'high';
  }
  return score >= thresholds.medium ? 'medium' : 'low';
}

export function buildDotHistogram(
  buckets: readonly ScoreBucket[],
  thresholds: Thresholds | null,
): DotHistogram {
  const counts = buckets.map((bucket) => bucket.candidates);
  const maxCount = Math.max(0, ...counts);
  const { unit, isTallestCut } = chooseDotScale(counts);
  const columns = buckets.map((bucket) => {
    const isCut = isTallestCut && bucket.candidates === maxCount;
    return {
      start: bucket.bucket_start,
      end: bucket.bucket_end,
      count: bucket.candidates,
      dotCount: isCut ? MAX_DOTS_PER_COLUMN : dotCountFor(bucket.candidates, unit),
      isCut,
      level: levelForScore(bucket.bucket_start, thresholds),
    };
  });
  return {
    columns,
    unit,
    maxDotCount: Math.max(0, ...columns.map((column) => column.dotCount)),
    hasCutColumn: isTallestCut,
  };
}

const MIN_TICK_SPACING = 0.08;

/** The score axis's ticks: 0 and 1, the two cut-offs, and 0.5 when it sits clear of them. */
export function scoreAxisTicks(thresholds: Thresholds | null): AxisTick[] {
  const cutOffs = thresholds ? [thresholds.medium, thresholds.high] : [];
  const plain = [0, 0.5, 1].filter((value) =>
    cutOffs.every((cutOff) => Math.abs(cutOff - value) >= MIN_TICK_SPACING),
  );
  const keptCutOffs = cutOffs.filter(
    (cutOff, index) => index === 0 || cutOff - (cutOffs[index - 1] ?? 0) >= MIN_TICK_SPACING,
  );
  return [
    ...plain.map((value) => ({ value, text: formatScore(value), isCutOff: false })),
    ...keptCutOffs.map((value) => ({ value, text: formatScore(value), isCutOff: true })),
  ].sort((a, b) => a.value - b.value);
}
