import type { CodePointSpan } from '../models/name-span.models';

const DEFANGED_DOT = '[.]';

/** The readable name behind a defanged one: each "[.]" back to ".". */
export function toReadableName(defangedName: string): string {
  return defangedName.replaceAll(DEFANGED_DOT, '.');
}

/** For each readable position, where it starts in the defanged name, plus one entry for the end. */
export function mapReadablePositions(defangedName: string): number[] {
  const characters = Array.from(defangedName);
  const positions: number[] = [];
  let index = 0;
  while (index < characters.length) {
    positions.push(index);
    const isDefangedDot =
      characters[index] === '[' && characters[index + 1] === '.' && characters[index + 2] === ']';
    index += isDefangedDot ? DEFANGED_DOT.length : 1;
  }
  positions.push(characters.length);
  return positions;
}

/**
 * Where a span of the readable name sits in the defanged name, or null when it is empty or runs
 * past the name (a span that doesn't fit is ignored, never stretched).
 */
export function toDefangedSpan(defangedName: string, span: CodePointSpan): CodePointSpan | null {
  return toDefangedSpanAt(mapReadablePositions(defangedName), span);
}

/** As `toDefangedSpan`, with the positions already mapped (for many spans on one name). */
export function toDefangedSpanAt(
  positions: readonly number[],
  span: CodePointSpan,
): CodePointSpan | null {
  const readableLength = positions.length - 1;
  if (
    !Number.isInteger(span.start) ||
    !Number.isInteger(span.end) ||
    span.start < 0 ||
    span.end > readableLength ||
    span.start >= span.end
  ) {
    return null;
  }
  const start = positions[span.start];
  const end = positions[span.end];
  return start === undefined || end === undefined ? null : { start, end };
}

/**
 * Where a readable position (a gap before that character, or the end) sits in the defanged name.
 */
export function toDefangedPositionAt(
  positions: readonly number[],
  position: number,
): number | null {
  if (!Number.isInteger(position) || position < 0) {
    return null;
  }
  return positions[position] ?? null;
}
