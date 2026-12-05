import type { LiveActivityFile } from '../models/site-data.models';
import { buildLiveActivityFile, buildLookalikeSighting } from '../testing/live-activity-files';
import {
  buildHeadline,
  buildLiveStreamView,
  buildMedian,
  buildMinuteSlots,
  buildMinuteTable,
  buildSightingRows,
  chooseAxisMax,
  describeLiveStatus,
  medianOf,
} from './live-stream-view';
import {
  LIVE_MINUTE_SLOT_COUNT,
  MAX_LIVE_SIGHTING_ROWS,
} from '../constants/live-stream-view.constants';

const NOW = '2026-12-09T05:12:00Z';

function sightings(count: number): ReturnType<typeof buildLookalikeSighting>[] {
  return Array.from({ length: count }, (_unused, index) =>
    buildLookalikeSighting({
      candidate_id: index.toString(16).padStart(12, '0'),
      display_domain_name: `northwind-${index.toString()}[.]test`,
      seen_at: new Date(Date.parse('2026-12-09T05:11:30Z') - index * 60_000).toISOString(),
    }),
  );
}

describe('live stream view', () => {
  describe('status', () => {
    it('connects until the first poll, then says the stream is paused without a file', () => {
      expect(describeLiveStatus(null, false, NOW)).toEqual({
        kind: 'connecting',
        text: 'Connecting',
      });
      expect(describeLiveStatus(null, true, NOW)).toEqual({
        kind: 'paused',
        text: 'Stream paused',
      });
    });

    it('is live while the file is under two minutes old, counting seconds', () => {
      const latest = buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:52Z' });
      expect(describeLiveStatus(latest, true, NOW)).toEqual({
        kind: 'live',
        text: 'Live · updated 8 s ago',
      });
      expect(describeLiveStatus(latest, true, '2026-12-09T05:13:52Z').kind).toBe('live');
      expect(describeLiveStatus(latest, true, '2026-12-09T05:11:50Z').text).toBe(
        'Live · updated just now',
      );
    });

    it('pauses once the file is over two minutes old, with the time it stopped', () => {
      const latest = buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:52.123456Z' });
      expect(describeLiveStatus(latest, true, '2026-12-09T05:13:53Z')).toEqual({
        kind: 'paused',
        text: 'Stream paused since 05:11 UTC',
      });
      expect(describeLiveStatus(latest, true, '2026-12-10T09:00:00Z').text).toMatch(
        /^Stream paused since Dec\.? 9, 2026, 05:11 UTC$/,
      );
    });
  });

  describe('minutes', () => {
    it('places each minute by its start, the current one last and marked so far', () => {
      const latest = buildLiveActivityFile();
      const slots = buildMinuteSlots(latest, null, 10_000);
      expect(slots).toHaveLength(LIVE_MINUTE_SLOT_COUNT);
      expect(slots.map((slot) => slot.position)).toEqual(
        Array.from({ length: LIVE_MINUTE_SLOT_COUNT }, (_unused, index) => index),
      );
      expect(slots[0]?.minuteStart).toBe('2026-12-09T04:12:00.000Z');
      const current = slots.at(-1);
      expect(current).toMatchObject({
        minuteStart: '2026-12-09T05:11:00.000Z',
        isCurrent: true,
        certificates: 7_800,
        heightRatio: 0.78,
        tooltip: '05:11 UTC, so far: 7,800 certificates',
      });
      expect(slots.filter((slot) => slot.isCurrent)).toHaveLength(1);
    });

    it('leaves minutes before the watcher started, and gaps, without a bar', () => {
      const latest = buildLiveActivityFile({ finishedMinuteCount: 5 });
      const withGap: LiveActivityFile = {
        ...latest,
        finished_minutes: latest.finished_minutes.filter((_minute, index) => index !== 2),
      };
      expect(buildMinuteSlots(withGap, null, 10_000).map((slot) => slot.position)).toEqual([
        54, 55, 57, 58, 59,
      ]);
    });

    it('aligns minutes written with fractions of a second', () => {
      const latest = buildLiveActivityFile({ finishedMinuteCount: 1 });
      const precise: LiveActivityFile = {
        ...latest,
        finished_minutes: [
          {
            minute_start: '2026-12-09T05:10:00.000000Z',
            certificates: 10,
            candidate_certificates: 2,
          },
        ],
      };
      const slots = buildMinuteSlots(precise, null, 10);
      expect(slots[0]).toMatchObject({
        position: 58,
        minuteStart: '2026-12-09T05:10:00.000Z',
        tooltip: '05:10 UTC: 10 certificates, 2 with a lookalike',
      });
    });

    it('keeps the minute that just left at -1, so it can slide out', () => {
      const previous = buildLiveActivityFile({ generatedAt: '2026-12-09T05:10:58Z' });
      const latest = buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:08Z' });
      const slots = buildMinuteSlots(latest, previous, 10_000);
      expect(slots[0]).toMatchObject({ position: -1, minuteStart: '2026-12-09T04:11:00.000Z' });
      expect(slots[1]).toMatchObject({ position: 0, minuteStart: '2026-12-09T04:12:00.000Z' });
      expect(slots).toHaveLength(LIVE_MINUTE_SLOT_COUNT + 1);
    });

    it('lets older minutes go at once when the hour moved on more than a minute', () => {
      const previous = buildLiveActivityFile({ generatedAt: '2026-12-09T05:01:58Z' });
      const latest = buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:08Z' });
      expect(buildMinuteSlots(latest, previous, 10_000)[0]?.position).toBe(0);
      expect(
        buildLiveStreamView({ latest, previous, hasPolled: true, now: NOW, publishedIds: null })
          .activity?.shiftMinutes,
      ).toBe(10);
    });

    it('rounds the axis up to 1, 2, 2.5 or 5 times a power of ten', () => {
      expect(chooseAxisMax(9_203)).toBe(10_000);
      expect(chooseAxisMax(10_500)).toBe(20_000);
      expect(chooseAxisMax(2_100)).toBe(2_500);
      expect(chooseAxisMax(4_999)).toBe(5_000);
      expect(chooseAxisMax(0)).toBe(10);
    });

    it('lists every minute in the table, newest first', () => {
      const table = buildMinuteTable(buildLiveActivityFile({ finishedMinuteCount: 2 }));
      expect(table.rows).toEqual([
        ['05:11 so far', '7,800', '0'],
        ['05:10', '9,000', '0'],
        ['05:09', '9,000', '0'],
      ]);
      expect(table.numericColumns).toEqual([1, 2]);
    });
  });

  describe('median', () => {
    it('takes the middle value, or the mean of the middle two', () => {
      expect(medianOf([5, 1, 9])).toBe(5);
      expect(medianOf([4, 1, 9, 6])).toBe(5);
      expect(medianOf([])).toBeNull();
    });

    it('draws the finished minutes’ median as a share of the axis, not the current one', () => {
      const latest = buildLiveActivityFile({ certificatesPerMinute: 9_000 });
      expect(buildMedian(latest.finished_minutes, 10_000)).toEqual({
        heightRatio: 0.9,
        text: '9,000',
      });
      expect(
        buildLiveStreamView({
          latest,
          previous: null,
          hasPolled: true,
          now: NOW,
          publishedIds: null,
        }).activity?.median?.text,
      ).toBe('9,000');
    });

    it('has no line before three minutes have finished', () => {
      const latest = buildLiveActivityFile({ finishedMinuteCount: 2 });
      expect(buildMedian(latest.finished_minutes, 10_000)).toBeNull();
    });
  });

  describe('headline', () => {
    it('totals the hour with the current minute and averages the finished minutes', () => {
      expect(buildHeadline(buildLiveActivityFile(), false)).toEqual({
        totalText: '538,800',
        totalCaption: 'certificates in the last hour',
        rateText: '9,000',
        isRateEstimate: false,
      });
    });

    it('says since when while the watcher has run under an hour, and when it paused', () => {
      const latest = buildLiveActivityFile({ finishedMinuteCount: 4 });
      expect(buildHeadline(latest, false).totalCaption).toBe('certificates since 05:07 UTC');
      expect(buildHeadline(latest, true).totalCaption).toBe(
        'certificates in the hour before the pause',
      );
    });

    it('estimates the rate from the current minute alone only after 10 seconds, as "about"', () => {
      const early = buildLiveActivityFile({
        generatedAt: '2026-12-09T05:11:30Z',
        finishedMinuteCount: 0,
        currentCertificates: 4_500,
      });
      expect(buildHeadline(early, false)).toMatchObject({
        totalText: '4,500',
        rateText: '9,000',
        isRateEstimate: true,
      });
      const tooEarly = buildLiveActivityFile({
        generatedAt: '2026-12-09T05:11:06Z',
        finishedMinuteCount: 0,
        currentCertificates: 800,
      });
      expect(buildHeadline(tooEarly, false).rateText).toBeNull();
    });
  });

  describe('newest lookalikes', () => {
    it('links only names in the published candidates, and says which are not published yet', () => {
      const latest = buildLiveActivityFile({ sightings: sightings(3) });
      const rows = buildSightingRows(latest, null, new Set(['000000000000', '000000000002']), NOW);
      expect(rows.map((row) => [row.isPublished, row.isAwaitingPublication])).toEqual([
        [true, false],
        [false, true],
        [true, false],
      ]);
      expect(rows[0]).toMatchObject({
        displayDomainName: 'northwind-0[.]test',
        brandDisplayName: 'PolarPay',
        matchKindLabel: 'Brand + word',
        seenAgo: '30 s ago',
      });
    });

    it('links nothing and claims nothing while the candidates are not loaded', () => {
      const rows = buildSightingRows(buildLiveActivityFile(), null, null, NOW);
      expect(rows[0]).toMatchObject({ isPublished: false, isAwaitingPublication: false });
    });

    it('marks the names that arrived since the previous file, and none on the first', () => {
      const previous = buildLiveActivityFile({ sightings: sightings(2).slice(1) });
      const latest = buildLiveActivityFile({ sightings: sightings(2) });
      expect(buildSightingRows(latest, null, null, NOW).some((row) => row.isNew)).toBe(false);
      expect(buildSightingRows(latest, previous, null, NOW).map((row) => row.isNew)).toEqual([
        true,
        false,
      ]);
    });

    it('shows at most five names', () => {
      const latest = buildLiveActivityFile({ sightings: sightings(20) });
      expect(buildSightingRows(latest, null, null, NOW)).toHaveLength(MAX_LIVE_SIGHTING_ROWS);
    });
  });

  it('builds nothing but the status until a file is read', () => {
    expect(
      buildLiveStreamView({
        latest: null,
        previous: null,
        hasPolled: true,
        now: NOW,
        publishedIds: null,
      }),
    ).toEqual({ status: { kind: 'paused', text: 'Stream paused' }, activity: null });
  });

  it('labels the axis and the times under the plot', () => {
    const view = buildLiveStreamView({
      latest: buildLiveActivityFile(),
      previous: null,
      hasPolled: true,
      now: NOW,
      publishedIds: null,
    });
    expect(view.activity?.axisTicks).toEqual([
      { text: '5K', heightRatio: 0.5 },
      { text: '10K', heightRatio: 1 },
    ]);
    expect(view.activity?.startLabel).toBe('04:12');
    expect(view.activity?.middleLabel).toBe('04:42');
    expect(view.activity?.chartLabel).toBe(
      'Certificates per minute over the last hour: between 9,000 and 9,000 a minute, and 7,800 so far in the current minute.',
    );
  });
});
