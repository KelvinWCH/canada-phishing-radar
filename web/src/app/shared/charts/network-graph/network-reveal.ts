import type { NetworkModel, NetworkNode } from '../../models/network-model.models';
import {
  REVEAL_FRAMES,
  GROW_FRAMES,
  REPLAY_FRAMES,
  MAX_PULSING_NODES,
} from '../../constants/network-reveal.constants';

export const RECENT_WINDOW_MS = 24 * 60 * 60 * 1000;

/**
 * The reveal time at `progress` (0 to 1) of a reveal paced by candidates: at each step the same
 * number of names appears, however their sightings bunch up in time.
 */
export function findPacedRevealTime(sortedTimes: readonly number[], progress: number): number {
  if (sortedTimes.length === 0) {
    return Number.POSITIVE_INFINITY;
  }
  if (progress >= 1) {
    return Number.POSITIVE_INFINITY;
  }
  const shown = Math.floor(Math.max(0, progress) * sortedTimes.length);
  return shown === 0 ? Number.NEGATIVE_INFINITY : (sortedTimes[shown - 1] ?? 0);
}

/**
 * The reveal time at `progress` of a replay through the calendar, from the first sighting to the
 * last.
 */
export function findReplayTime(model: NetworkModel, progress: number): number {
  if (progress >= 1) {
    return Number.POSITIVE_INFINITY;
  }
  const share = Math.max(0, progress);
  return model.firstSeenAt + (model.lastSeenAt - model.firstSeenAt) * share;
}

/** The candidates' first sightings, earliest first, for a paced reveal. */
export function findCandidateTimes(model: NetworkModel): number[] {
  return model.nodes
    .filter((node) => node.kind === 'candidate')
    .map((node) => node.revealAt)
    .sort((a, b) => a - b);
}

/**
 * How far a node has grown in at `progress` of a reveal paced by candidates, from 0 (just shown) to
 * 1 (full size): it grows over GROW_FRAMES from the step that shows it.
 */
export function findPacedGrowth(
  sortedTimes: readonly number[],
  revealAt: number,
  progress: number,
): number {
  if (progress >= 1 || sortedTimes.length === 0) {
    return 1;
  }
  const shownAt = (findFirstIndexAtOrAfter(sortedTimes, revealAt) + 1) / sortedTimes.length;
  return clampShare(((progress - shownAt) * REVEAL_FRAMES) / GROW_FRAMES);
}

/** How far a node has grown in at `progress` of a replay through the calendar, from 0 to 1. */
export function findReplayGrowth(model: NetworkModel, revealAt: number, progress: number): number {
  const span = ((model.lastSeenAt - model.firstSeenAt) * GROW_FRAMES) / REPLAY_FRAMES;
  if (progress >= 1 || !(span > 0)) {
    return 1;
  }
  return clampShare((findReplayTime(model, progress) - revealAt) / span);
}

function findFirstIndexAtOrAfter(sortedTimes: readonly number[], time: number): number {
  let low = 0;
  let high = sortedTimes.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if ((sortedTimes[middle] ?? Number.POSITIVE_INFINITY) < time) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return low;
}

function clampShare(share: number): number {
  return Math.min(1, Math.max(0, share));
}

/** Whether a node shows at `revealTime`. */
export function isRevealed(node: Pick<NetworkNode, 'revealAt'>, revealTime: number): boolean {
  return node.revealAt <= revealTime;
}

/** How many candidates show at `revealTime`. */
export function countRevealedCandidates(model: NetworkModel, revealTime: number): number {
  return model.nodes.filter((node) => node.kind === 'candidate' && isRevealed(node, revealTime))
    .length;
}

/**
 * The candidates that pulse as recent: first seen within RECENT_WINDOW_MS of `nowMs`, at most
 * MAX_PULSING_NODES of them, the newest first.
 */
export function findRecentIds(model: NetworkModel, nowMs: number): ReadonlySet<string> {
  return new Set(
    model.nodes
      .filter((node) => node.kind === 'candidate' && nowMs - node.revealAt <= RECENT_WINDOW_MS)
      .sort((a, b) => b.revealAt - a.revealAt)
      .slice(0, MAX_PULSING_NODES)
      .map((node) => node.id),
  );
}
