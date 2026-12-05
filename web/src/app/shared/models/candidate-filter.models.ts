import type { MatchKind, RiskLevel, SightingSource } from './site-data.models';
import type { ScoreBand } from './candidate-query.models';
import type { ASSESSMENT_CHOICES } from '../views/candidate-filter';
import type { SharedFact } from './shared-evidence.models';
import type { PAGE_FACT_CHOICES, PERIODS } from '../constants/candidate-filter.constants';

/** Only the candidates that share one fact with a given candidate, named by its id. */
export interface SharedFilter {
  readonly fact: SharedFact;
  readonly candidateId: string;
}

export interface CandidateFilter {
  readonly search: string;
  readonly brandId: string | null;
  readonly riskLevel: RiskLevel | null;
  readonly source: SightingSource | null;
  readonly matchKind: MatchKind | null;
  readonly period: Period;
  readonly assessment: AssessmentChoice;
  readonly day: string | null;
  readonly scoreBand: ScoreBand | null;
  readonly tld: string | null;
  readonly shared: SharedFilter | null;
  readonly pageFact: PageFactChoice | null;
}

/** The raw query parameters, exactly as the router hands them over. */
export interface CandidateQueryParams {
  readonly search?: string | undefined;
  readonly brand?: string | undefined;
  readonly level?: string | undefined;
  readonly source?: string | undefined;
  readonly matchKind?: string | undefined;
  readonly period?: string | undefined;
  readonly assessment?: string | undefined;
  readonly day?: string | undefined;
  readonly score?: string | undefined;
  readonly tld?: string | undefined;
  readonly shared?: string | undefined;
  readonly sharedWith?: string | undefined;
  readonly pageFact?: string | undefined;
}

export interface LinkedFilterChip {
  readonly key: LinkedFilterKey;
  readonly label: string;
}

/** The note beside the result count, and its button, when the default hides some candidates. */
export interface HiddenLegitimateNote {
  readonly message: string;
  readonly actionLabel: string;
}

export type Period = (typeof PERIODS)[number];
export type AssessmentChoice = (typeof ASSESSMENT_CHOICES)[number];
export type PageFactChoice = (typeof PAGE_FACT_CHOICES)[number];
export type LinkedFilterKey = 'day' | 'scoreBand' | 'tld';
