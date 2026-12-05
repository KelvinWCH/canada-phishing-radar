import type { AssessmentOutcome, MatchKind, RiskLevel, SightingSource } from './site-data.models';
/**
 * A score band in the address, such as "0.80-0.85": its start counts, its end only when it is 1.
 */
export interface ScoreBand {
  readonly start: number;
  readonly end: number;
}

/** The query parameters a chart mark may set on `/candidates`. */
export interface CandidateQuery {
  readonly brand?: string;
  readonly level?: RiskLevel;
  readonly source?: SightingSource;
  readonly matchKind?: MatchKind;
  readonly period?: '24h' | '7d' | '30d';
  readonly assessment: AssessmentOutcome | 'all';
  readonly day?: string;
  readonly score?: string;
  readonly tld?: string;
}

export type CandidateQueryParts = Omit<CandidateQuery, 'assessment'> & {
  readonly assessment?: AssessmentOutcome | 'all';
};
