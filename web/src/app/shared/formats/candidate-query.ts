import type {
  CandidateQueryParts,
  CandidateQuery,
  ScoreBand,
} from '../models/candidate-query.models';

/** A query for the rows behind an aggregate. */
export function candidateQuery(parts: CandidateQueryParts): CandidateQuery {
  return { ...parts, assessment: parts.assessment ?? 'all' };
}

const SCORE_BAND_PATTERN = /^(0\.\d{2}|1\.00)-(0\.\d{2}|1\.00)$/;

/** A score band as it goes in the address: "0.80-0.85". */
export function formatScoreBand(band: ScoreBand): string {
  return `${band.start.toFixed(2)}-${band.end.toFixed(2)}`;
}

/** Reads a score band from the address; anything malformed, empty or reversed is null. */
export function parseScoreBand(value: string | undefined): ScoreBand | null {
  const match = SCORE_BAND_PATTERN.exec(value ?? '');
  if (!match) {
    return null;
  }
  const start = Number(match[1]);
  const end = Number(match[2]);
  return start < end ? { start, end } : null;
}

/** Whether a score falls in a band: its start counts, its end only when the band ends at 1. */
export function isInScoreBand(score: number, band: ScoreBand): boolean {
  return score >= band.start && (score < band.end || (band.end >= 1 && score <= 1));
}

const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Reads a YYYY-MM-DD day from the address; anything else, or a date that doesn't exist, is null.
 */
export function parseDay(value: string | undefined): string | null {
  if (value === undefined || !DAY_PATTERN.test(value)) {
    return null;
  }
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value) ? value : null;
}

const TLD_PATTERN = /^[\p{L}\p{N}-]{1,63}$/u;

/** Reads an ending from the address, lowercased; anything that is not one label is null. */
export function parseTld(value: string | undefined): string | null {
  const tld = (value ?? '').trim().toLowerCase();
  return TLD_PATTERN.test(tld) ? tld : null;
}

/** A candidate's ending, read from its defanged name: the text after the last "[.]". */
export function tldOf(displayDomainName: string): string {
  const labels = displayDomainName.replaceAll('[.]', '.').split('.');
  return (labels.at(-1) ?? '').toLowerCase();
}
