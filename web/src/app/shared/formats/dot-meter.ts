/**
 * How many of a dot meter's dots a share fills: each dot stands for an equal part of the whole (a
 * twentieth is 5%), rounded to the nearest dot, so a meter never claims more than its text.
 */
export function filledDotCount(share: number, dotCount: number): number {
  if (!Number.isFinite(share) || dotCount <= 0) {
    return 0;
  }
  return Math.min(dotCount, Math.max(0, Math.round(share * dotCount)));
}

/** What one dot of a meter stands for, in words: "Each dot is 5%". */
export function dotMeterKey(dotCount: number): string {
  const percent = dotCount > 0 ? 100 / dotCount : 0;
  const text = Number.isInteger(percent) ? percent.toString() : percent.toFixed(1);
  return `Each dot is ${text}%`;
}
