import type { PointerSample, PanVelocity } from '../../models/graph-motion.models';
import {
  FLICK_SAMPLE_MILLISECONDS,
  FLICK_MIN_SPEED,
  GLIDE_SPEED_KEPT_PER_FRAME,
  GLIDE_MIN_SPEED_PX,
} from '../../constants/graph-motion.constants';

const MILLISECONDS_PER_FRAME = 1000 / 60;

/** Fast at first, then settling: the eased share for progress from 0 to 1. */
export function easeOutCubic(progress: number): number {
  const clamped = Math.min(1, Math.max(0, progress));
  return 1 - (1 - clamped) ** 3;
}

const GROW_OVERSHOOT = 1.4;
const GROW_START_SCALE = 0.15;

/**
 * A node's size as it grows in, for its growth from 0 to 1: from small, a little past, then back.
 */
export function growScale(growth: number): number {
  const progress = Math.min(1, Math.max(0, growth));
  const rest = progress - 1;
  const eased = 1 + (GROW_OVERSHOOT + 1) * rest ** 3 + GROW_OVERSHOOT * rest ** 2;
  return GROW_START_SCALE + (1 - GROW_START_SCALE) * eased;
}

/**
 * How fast a drag was moving when it was let go at `releaseTime`, in pixels a frame, from its last
 * samples; null when it was slow, or had stopped before the release (no glide then).
 */
export function findFlickVelocity(
  samples: readonly PointerSample[],
  releaseTime: number,
): PanVelocity | null {
  const last = samples.at(-1);
  if (last === undefined || releaseTime - last.time > FLICK_SAMPLE_MILLISECONDS) {
    return null;
  }
  const first = samples.find((sample) => last.time - sample.time <= FLICK_SAMPLE_MILLISECONDS);
  const elapsed = first === undefined ? 0 : last.time - first.time;
  if (first === undefined || !(elapsed > 0)) {
    return null;
  }
  const speedX = (last.x - first.x) / elapsed;
  const speedY = (last.y - first.y) / elapsed;
  if (Math.hypot(speedX, speedY) < FLICK_MIN_SPEED) {
    return null;
  }
  return { x: speedX * MILLISECONDS_PER_FRAME, y: speedY * MILLISECONDS_PER_FRAME };
}

/** The glide's speed one frame on, or null once it has slowed to a stop. */
export function slowGlide(velocity: PanVelocity): PanVelocity | null {
  const next = {
    x: velocity.x * GLIDE_SPEED_KEPT_PER_FRAME,
    y: velocity.y * GLIDE_SPEED_KEPT_PER_FRAME,
  };
  return Math.hypot(next.x, next.y) < GLIDE_MIN_SPEED_PX ? null : next;
}
