import { describe, expect, it } from 'vitest';
import type { ScoreBucket } from '../../models/site-data.models';
import {
  buildDotHistogram,
  chooseDotScale,
  chooseDotUnit,
  dotCountFor,
  levelForScore,
  scoreAxisTicks,
} from './dot-histogram';

function bucket(start: number, candidates: number): ScoreBucket {
  return { bucket_start: start, bucket_end: start + 0.05, candidates };
}

describe('dotCountFor', () => {
  it('rounds to the nearest dot, but gives any count at least one', () => {
    expect(dotCountFor(0, 10)).toBe(0);
    expect(dotCountFor(2, 10)).toBe(1);
    expect(dotCountFor(15, 10)).toBe(2);
    expect(dotCountFor(201, 10)).toBe(20);
  });
});

describe('chooseDotUnit', () => {
  it('uses one dot per candidate while the tallest column fits', () => {
    expect(chooseDotUnit(12, 12)).toBe(1);
    expect(chooseDotUnit(20)).toBe(1);
    expect(chooseDotUnit(0)).toBe(1);
  });

  it('steps up through round units for taller columns', () => {
    expect(chooseDotUnit(13, 12)).toBe(2);
    expect(chooseDotUnit(31, 12)).toBe(5);
    expect(chooseDotUnit(6000, 12)).toBe(500);
    expect(chooseDotUnit(201)).toBe(10);
  });
});

describe('chooseDotScale', () => {
  it('cuts a column that towers over the rest, so the rest keep a finer unit', () => {
    expect(chooseDotScale([771, 36, 188, 14, 201, 103])).toEqual({ unit: 10, isTallestCut: true });
  });

  it('fits every column when the tallest is not far above the next', () => {
    expect(chooseDotScale([250, 201, 30])).toEqual({ unit: 20, isTallestCut: false });
    expect(chooseDotScale([3, 0, 2, 1])).toEqual({ unit: 1, isTallestCut: false });
  });

  it('never cuts when two columns share the tallest count', () => {
    expect(chooseDotScale([900, 900, 5])).toEqual({ unit: 50, isTallestCut: false });
  });
});

describe('levelForScore', () => {
  const thresholds = { medium: 0.2, high: 0.35 };

  it('places a score at a threshold in the higher level', () => {
    expect(levelForScore(0.35, thresholds)).toBe('high');
    expect(levelForScore(0.2, thresholds)).toBe('medium');
    expect(levelForScore(0.1, thresholds)).toBe('low');
  });

  it('gives no level without thresholds', () => {
    expect(levelForScore(0.9, null)).toBeNull();
  });
});

describe('buildDotHistogram', () => {
  it('draws at least one dot for any non-empty bucket and none for an empty one', () => {
    const histogram = buildDotHistogram([bucket(0, 0), bucket(0.05, 1), bucket(0.1, 31)], null);
    expect(histogram.unit).toBe(2);
    expect(histogram.columns.map((column) => column.dotCount)).toEqual([0, 1, 16]);
    expect(histogram.maxDotCount).toBe(16);
    expect(histogram.hasCutColumn).toBe(false);
  });

  it('stops a towering column at the cap, cut short, and sizes the rest by the next tallest', () => {
    const histogram = buildDotHistogram([bucket(0, 771), bucket(0.05, 36), bucket(0.1, 201)], null);
    expect(histogram.unit).toBe(10);
    expect(histogram.hasCutColumn).toBe(true);
    expect(histogram.columns.map((column) => [column.dotCount, column.isCut])).toEqual([
      [20, true],
      [4, false],
      [20, false],
    ]);
  });

  it('colors each column by the level of its lowest score', () => {
    const histogram = buildDotHistogram([bucket(0.15, 2), bucket(0.3, 2), bucket(0.35, 2)], {
      medium: 0.2,
      high: 0.35,
    });
    expect(histogram.columns.map((column) => column.level)).toEqual(['low', 'medium', 'high']);
  });

  it('gives a column that a cut-off crosses the level below the cut-off', () => {
    const histogram = buildDotHistogram([bucket(0, 9), bucket(0.35, 4), bucket(0.4, 1)], {
      medium: 0.01,
      high: 0.38,
    });
    expect(histogram.columns.map((column) => column.level)).toEqual(['low', 'medium', 'high']);
  });
});

describe('scoreAxisTicks', () => {
  it('shows the ends and the middle without thresholds', () => {
    expect(scoreAxisTicks(null).map((tick) => tick.value)).toEqual([0, 0.5, 1]);
  });

  it('adds the cut-offs and drops plain ticks that would crowd them', () => {
    const ticks = scoreAxisTicks({ medium: 0.55, high: 0.95 });
    expect(ticks.map((tick) => [tick.value, tick.isCutOff])).toEqual([
      [0, false],
      [0.55, true],
      [0.95, true],
    ]);
  });

  it('keeps only the first of two cut-offs that sit too close together', () => {
    expect(
      scoreAxisTicks({ medium: 0.3, high: 0.33 }).filter((tick) => tick.isCutOff),
    ).toHaveLength(1);
  });
});
