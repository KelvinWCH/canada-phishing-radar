import { describe, expect, it } from 'vitest';
import { buildAssessment, buildCandidateRecord } from '../shared/testing/candidate-records';
import {
  buildLiveActivityFile,
  buildLookalikeSighting,
} from '../shared/testing/live-activity-files';
import {
  buildMapLiveStatus,
  findDefaultMapScope,
  mergeLiveSightings,
  parseMapFocus,
  parseMapScope,
  toScopeParam,
} from './network-page-view';
import { MAX_MAP_SIGHTINGS } from './constants/network-page-view.constants';

describe('the map address', () => {
  it('opens on a well-formed candidate id only', () => {
    expect(parseMapFocus('0123456789ab')).toBe('0123456789ab');
    expect(parseMapFocus('login.example.test')).toBeNull();
    expect(parseMapFocus('brand:polarpay')).toBeNull();
    expect(parseMapFocus('0123456789AB')).toBeNull();
    expect(parseMapFocus('')).toBeNull();
    expect(parseMapFocus(undefined)).toBeNull();
  });

  it('opens on the names with signs of phishing, unless the name it opens on has none', () => {
    const candidates = [
      buildCandidateRecord({
        candidate_id: 'aaaaaaaaaaa1',
        assessment: buildAssessment('phishing_signs'),
      }),
      buildCandidateRecord({
        candidate_id: 'aaaaaaaaaaa2',
        assessment: buildAssessment('unclear'),
      }),
    ];
    expect(findDefaultMapScope(null, candidates)).toBe('signal');
    expect(findDefaultMapScope('aaaaaaaaaaa1', candidates)).toBe('signal');
    expect(findDefaultMapScope('aaaaaaaaaaa2', candidates)).toBe('all');
    expect(findDefaultMapScope('ffffffffffff', candidates)).toBe('signal');
    expect(findDefaultMapScope('aaaaaaaaaaa2', null)).toBe('signal');
  });

  it('shows every name or the signs of phishing when asked, and the default otherwise', () => {
    expect(parseMapScope('all', 'signal')).toBe('all');
    expect(parseMapScope('signal', 'all')).toBe('signal');
    expect(parseMapScope('everything', 'signal')).toBe('signal');
    expect(parseMapScope(undefined, 'all')).toBe('all');
  });

  it('opens the old campaigns-only address on every name, which holds the campaigns', () => {
    expect(parseMapScope('campaigns', 'signal')).toBe('all');
  });

  it('keeps the default scope out of the address', () => {
    expect(toScopeParam('signal', 'signal')).toBeNull();
    expect(toScopeParam('all', 'signal')).toBe('all');
    expect(toScopeParam('all', 'all')).toBeNull();
    expect(toScopeParam('signal', 'all')).toBe('signal');
  });
});

describe('mergeLiveSightings', () => {
  const first = buildLiveActivityFile({
    sightings: [
      buildLookalikeSighting({ candidate_id: 'cccccccccc02', seen_at: '2026-12-09T05:11:26Z' }),
      buildLookalikeSighting({ candidate_id: 'cccccccccc01', seen_at: '2026-12-09T05:09:39Z' }),
    ],
  });

  it("takes the first read's names as seen before the map opened, oldest first", () => {
    const kept = mergeLiveSightings(null, first);
    expect(kept.map((sighting) => [sighting.id, sighting.isFresh])).toEqual([
      ['cccccccccc01', false],
      ['cccccccccc02', false],
    ]);
    expect(kept[0]).toEqual({
      id: 'cccccccccc01',
      label: 'polarpay-login[.]example',
      brandId: 'polarpay',
      brandName: 'PolarPay',
      matchKind: 'combo',
      seenAt: Date.parse('2026-12-09T05:09:39Z'),
      isFresh: false,
    });
  });

  it("marks a later read's new names fresh and keeps the known ones as they were", () => {
    const kept = mergeLiveSightings(null, first);
    const second = buildLiveActivityFile({
      generatedAt: '2026-12-09T05:12:02Z',
      sightings: [
        buildLookalikeSighting({ candidate_id: 'cccccccccc03', seen_at: '2026-12-09T05:11:58Z' }),
        ...first.newest_sightings,
      ],
    });
    const merged = mergeLiveSightings(kept, second);
    expect(merged.map((sighting) => [sighting.id, sighting.isFresh])).toEqual([
      ['cccccccccc01', false],
      ['cccccccccc02', false],
      ['cccccccccc03', true],
    ]);
    expect(merged[0]).toBe(kept[0]);
  });

  it('returns the kept list itself when a read brings no new name', () => {
    const kept = mergeLiveSightings(null, first);
    expect(mergeLiveSightings(kept, first)).toBe(kept);
  });

  it('keeps only the newest names', () => {
    let kept = mergeLiveSightings(null, first);
    for (let index = 0; index < MAX_MAP_SIGHTINGS + 5; index += 1) {
      const id = `dd${index.toString().padStart(10, '0')}`;
      const seenAt = new Date(Date.parse('2026-12-09T05:12:00Z') + index * 1000).toISOString();
      kept = mergeLiveSightings(
        kept,
        buildLiveActivityFile({
          sightings: [buildLookalikeSighting({ candidate_id: id, seen_at: seenAt })],
        }),
      );
    }
    expect(kept).toHaveLength(MAX_MAP_SIGHTINGS);
    expect(kept.at(-1)?.id).toBe(`dd${(MAX_MAP_SIGHTINGS + 4).toString().padStart(10, '0')}`);
    expect(kept.some((sighting) => sighting.id === 'cccccccccc01')).toBe(false);
  });
});

describe('buildMapLiveStatus', () => {
  const file = buildLiveActivityFile({ certificatesPerMinute: 14_897 });

  it('says the stream is live with its rate a minute', () => {
    expect(buildMapLiveStatus(file, true, '2026-12-09T05:12:00Z')).toEqual({
      kind: 'live',
      text: 'Live',
      rateText: '14,897 certificates a minute',
    });
  });

  it('says plainly when the stream is paused or not read yet, without a rate', () => {
    expect(buildMapLiveStatus(file, true, '2026-12-09T05:20:00Z')).toEqual({
      kind: 'paused',
      text: 'Stream paused since 05:11 UTC',
      rateText: null,
    });
    expect(buildMapLiveStatus(null, false, '2026-12-09T05:12:00Z')).toEqual({
      kind: 'connecting',
      text: 'Connecting',
      rateText: null,
    });
    expect(buildMapLiveStatus(null, true, '2026-12-09T05:12:00Z')).toMatchObject({
      kind: 'paused',
      text: 'Stream paused',
    });
  });
});
