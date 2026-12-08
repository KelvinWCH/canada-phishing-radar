import { describe, expect, it } from 'vitest';
import { buildCandidateRecord } from '../../testing/candidate-records';
import { buildNetworkFixture } from '../../testing/network-records';
import { buildNetwork } from '../network-model';
import {
  countRevealedCandidates,
  findCandidateTimes,
  findPacedGrowth,
  findPacedRevealTime,
  findRecentIds,
  findReplayGrowth,
  findReplayTime,
  isRevealed,
} from './network-reveal';
import {
  GROW_FRAMES,
  MAX_PULSING_NODES,
  REPLAY_FRAMES,
  REVEAL_FRAMES,
} from '../../constants/network-reveal.constants';

describe('the paced reveal', () => {
  it('shows nothing at the start, an even share of names on the way, and all at the end', () => {
    const times = [10, 20, 30, 40];
    expect(findPacedRevealTime(times, 0)).toBe(Number.NEGATIVE_INFINITY);
    expect(findPacedRevealTime(times, 0.25)).toBe(10);
    expect(findPacedRevealTime(times, 0.5)).toBe(20);
    expect(findPacedRevealTime(times, 0.99)).toBe(30);
    expect(findPacedRevealTime(times, 1)).toBe(Number.POSITIVE_INFINITY);
    expect(findPacedRevealTime([], 0.5)).toBe(Number.POSITIVE_INFINITY);
  });
});

describe('growing in', () => {
  it('grows a name in over a few frames from the step of a paced reveal that shows it', () => {
    const times = [10, 20, 30, 40];
    expect(findPacedGrowth(times, 20, 0.25)).toBe(0);
    expect(findPacedGrowth(times, 20, 0.5)).toBe(0);
    expect(findPacedGrowth(times, 20, 0.5 + GROW_FRAMES / 2 / REVEAL_FRAMES)).toBeCloseTo(0.5, 9);
    expect(findPacedGrowth(times, 20, 0.5 + GROW_FRAMES / REVEAL_FRAMES)).toBeCloseTo(1, 9);
    expect(findPacedGrowth(times, 20, 0.5 + (GROW_FRAMES + 1) / REVEAL_FRAMES)).toBe(1);
    expect(findPacedGrowth(times, 40, 0.99)).toBe(0);
    expect(findPacedGrowth(times, 40, 1)).toBe(1);
    expect(findPacedGrowth([], 20, 0.5)).toBe(1);
  });

  it('grows a node in over a few frames of a replay from its own time', () => {
    const { candidates, graph } = buildNetworkFixture();
    const network = buildNetwork({ graph, candidates, scope: 'all' });
    const middle = (network.firstSeenAt + network.lastSeenAt) / 2;
    expect(findReplayGrowth(network, middle, 0.4)).toBe(0);
    expect(findReplayGrowth(network, middle, 0.5)).toBe(0);
    expect(findReplayGrowth(network, middle, 0.5 + GROW_FRAMES / 2 / REPLAY_FRAMES)).toBeCloseTo(
      0.5,
      9,
    );
    expect(findReplayGrowth(network, middle, 0.5 + GROW_FRAMES / REPLAY_FRAMES)).toBeCloseTo(1, 9);
    expect(findReplayGrowth(network, middle, 0.5 + (GROW_FRAMES + 1) / REPLAY_FRAMES)).toBe(1);
    expect(findReplayGrowth(network, middle, 1)).toBe(1);
    const single = { ...network, lastSeenAt: network.firstSeenAt };
    expect(findReplayGrowth(single, network.firstSeenAt, 0.5)).toBe(1);
  });
});

describe('the replay', () => {
  const { candidates, graph } = buildNetworkFixture();
  const network = buildNetwork({ graph, candidates, scope: 'all' });

  it('runs through the calendar from the first sighting to the last', () => {
    expect(findReplayTime(network, 0)).toBe(network.firstSeenAt);
    expect(findReplayTime(network, 0.5)).toBe((network.firstSeenAt + network.lastSeenAt) / 2);
    expect(findReplayTime(network, 1)).toBe(Number.POSITIVE_INFINITY);
  });

  it('counts the candidates shown at a time', () => {
    expect(countRevealedCandidates(network, Number.NEGATIVE_INFINITY)).toBe(0);
    expect(countRevealedCandidates(network, Date.parse('2026-12-03T00:00:00Z'))).toBe(3);
    expect(countRevealedCandidates(network, Number.POSITIVE_INFINITY)).toBe(7);
    expect(findCandidateTimes(network)).toHaveLength(7);
  });

  it('reveals a node once its time has come', () => {
    expect(isRevealed({ revealAt: 5 }, 5)).toBe(true);
    expect(isRevealed({ revealAt: 6 }, 5)).toBe(false);
  });
});

describe('findRecentIds', () => {
  const { candidates, graph } = buildNetworkFixture();
  const network = buildNetwork({ graph, candidates, scope: 'all' });

  it('pulses the candidates first seen in the last day before publishing', () => {
    const recent = findRecentIds(network, Date.parse('2026-12-09T05:00:00Z'));
    expect([...recent]).toEqual(['aaaaaaaaaaa5', 'aaaaaaaaaaa4']);
  });

  it('pulses at most a dozen, the newest first', () => {
    const now = Date.parse('2026-12-09T05:00:00Z');
    const many = buildNetwork({
      graph: null,
      candidates: Array.from({ length: 30 }, (_, index) =>
        buildCandidateRecord({
          candidate_id: index.toString(16).padStart(12, '0'),
          first_seen_at: new Date(now - index * 60_000).toISOString(),
        }),
      ),
      scope: 'all',
    });
    const recent = [...findRecentIds(many, now)];
    expect(recent).toHaveLength(MAX_PULSING_NODES);
    expect(recent[0]).toBe('000000000000');
  });
});
