const LOCALE = 'en-CA';

const WHOLE_NUMBER_FORMAT = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 0 });
const COMPACT_FORMAT = new Intl.NumberFormat(LOCALE, {
  notation: 'compact',
  maximumFractionDigits: 1,
});

/** Formats a count in full below 10,000 and compactly above (12.9K). */
export function formatCount(count: number): string {
  return Math.abs(count) < 10_000
    ? WHOLE_NUMBER_FORMAT.format(count)
    : COMPACT_FORMAT.format(count);
}

/** Formats a count in full however large, such as 433,255, where the exact figure matters. */
export function formatExactCount(count: number): string {
  return WHOLE_NUMBER_FORMAT.format(count);
}

/** Formats a 0–1 score with two decimals, such as 0.96, or more where they matter (0.7507). */
export function formatScore(score: number, fractionDigits = 2): string {
  return score.toFixed(fractionDigits);
}

/** Formats a 0–1 ratio as a whole percentage, such as 87%. */
export function formatPercent(ratio: number, fractionDigits = 0): string {
  return `${(ratio * 100).toFixed(fractionDigits)}%`;
}

/**
 * Formats a change in score, such as +0.31 or −0.02, and "<0.01" for a change too small to show
 * with two decimals (its bar and its words still say which way it goes).
 */
export function formatScoreChange(change: number): string {
  const magnitude = Math.abs(change);
  if (magnitude === 0) {
    return '0.00';
  }
  if (magnitude < 0.005) {
    return '<0.01';
  }
  return `${change < 0 ? '−' : '+'}${magnitude.toFixed(2)}`;
}

/** Formats a signed model contribution, such as +1.30 or −0.28. */
export function formatContribution(contribution: number): string {
  const magnitude = Math.abs(contribution).toFixed(2);
  return contribution < 0 ? `−${magnitude}` : `+${magnitude}`;
}

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB'] as const;
const BYTES_PER_GIGABYTE = 1_000_000_000;

/** Formats a byte count with binary steps, such as 1.4 GB. */
export function formatBytes(byteCount: number): string {
  let value = byteCount;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  const fractionDigits = value < 10 && unitIndex > 0 ? 1 : 0;
  return `${value.toFixed(fractionDigits)} ${BYTE_UNITS[unitIndex] ?? 'B'}`;
}

/**
 * Formats a byte count in decimal gigabytes with one decimal, such as 8.0 GB for an "8 GB" machine.
 */
export function formatGigabytes(byteCount: number): string {
  return `${(byteCount / BYTES_PER_GIGABYTE).toFixed(1)} GB`;
}

/** Formats a duration in seconds, such as 4.2 s, 3 min or 1.5 h. */
export function formatDurationSeconds(seconds: number): string {
  if (seconds < 60) {
    return `${seconds < 10 ? seconds.toFixed(1) : Math.round(seconds).toString()} s`;
  }
  if (seconds < 3600) {
    return `${Math.round(seconds / 60).toString()} min`;
  }
  return `${(seconds / 3600).toFixed(1)} h`;
}
