import type { CandidateRecord } from '../models/site-data.models';
import { countRegistrableDomainNames } from '../formats/candidate-groups';
import { isCandidateId } from '../formats/candidate-id';
import {
  formatScoreBand,
  isInScoreBand,
  parseDay,
  parseScoreBand,
  parseTld,
  tldOf,
} from '../formats/candidate-query';
import { formatCount, formatScore } from '../formats/number-format';
import { formatShortDate } from '../formats/time-format';
import { isSharingFact } from './shared-evidence';
import { isInstantRedirectToBrand } from './page-visit-view';
import type {
  Period,
  AssessmentChoice,
  CandidateFilter,
  CandidateQueryParams,
  SharedFilter,
  LinkedFilterChip,
  HiddenLegitimateNote,
  PageFactChoice,
} from '../models/candidate-filter.models';
import {
  ASSESSMENT_OUTCOMES,
  MATCH_KINDS,
  RISK_LEVELS,
  SIGHTING_SOURCES,
} from '../constants/contract-labels.constants';
import {
  DEFAULT_ASSESSMENT_CHOICE,
  PAGE_FACT_CHOICES,
  PERIODS,
} from '../constants/candidate-filter.constants';
import { SHARED_FACTS } from '../constants/shared-evidence.constants';

export const ASSESSMENT_CHOICES = [
  'all_but_probably_legitimate',
  ...ASSESSMENT_OUTCOMES,
  'all',
] as const;
const PERIOD_HOURS: Readonly<Record<Exclude<Period, 'all'>, number>> = {
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
};

const MILLISECONDS_PER_HOUR = 3_600_000;
const MAX_SEARCH_LENGTH = 100;
const BRAND_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const DEFAULT_FILTER: CandidateFilter = {
  search: '',
  brandId: null,
  riskLevel: null,
  source: null,
  matchKind: null,
  period: 'all',
  assessment: DEFAULT_ASSESSMENT_CHOICE,
  day: null,
  scoreBand: null,
  tld: null,
  shared: null,
  pageFact: null,
};

function pickAllowed<T extends string>(allowed: readonly T[], value: string | undefined): T | null {
  return allowed.find((item) => item === value) ?? null;
}

/** Parses untrusted query parameters; anything unknown falls back to the default. */
export function parseCandidateFilter(params: CandidateQueryParams): CandidateFilter {
  const brand = params.brand ?? '';
  return {
    search: (params.search ?? '').slice(0, MAX_SEARCH_LENGTH),
    brandId: BRAND_ID_PATTERN.test(brand) ? brand : null,
    riskLevel: pickAllowed(RISK_LEVELS, params.level),
    source: pickAllowed(SIGHTING_SOURCES, params.source),
    matchKind: pickAllowed(MATCH_KINDS, params.matchKind),
    period: pickAllowed(PERIODS, params.period) ?? 'all',
    assessment: pickAllowed(ASSESSMENT_CHOICES, params.assessment) ?? DEFAULT_ASSESSMENT_CHOICE,
    day: parseDay(params.day),
    scoreBand: parseScoreBand(params.score),
    tld: parseTld(params.tld),
    shared: parseSharedFilter(params),
    pageFact: pickAllowed(PAGE_FACT_CHOICES, params.pageFact),
  };
}

function parseSharedFilter(params: CandidateQueryParams): SharedFilter | null {
  const fact = pickAllowed(SHARED_FACTS, params.shared);
  return fact !== null && isCandidateId(params.sharedWith)
    ? { fact, candidateId: params.sharedWith }
    : null;
}

/** The query parameters for a filter; null removes a parameter, so defaults stay out of the URL. */
export function toQueryParams(filter: CandidateFilter): Record<string, string | null> {
  return {
    search: filter.search.trim() === '' ? null : filter.search,
    brand: filter.brandId,
    level: filter.riskLevel,
    source: filter.source,
    matchKind: filter.matchKind,
    period: filter.period === 'all' ? null : filter.period,
    assessment: filter.assessment === DEFAULT_ASSESSMENT_CHOICE ? null : filter.assessment,
    day: filter.day,
    score: filter.scoreBand ? formatScoreBand(filter.scoreBand) : null,
    tld: filter.tld,
    shared: filter.shared?.fact ?? null,
    sharedWith: filter.shared?.candidateId ?? null,
    pageFact: filter.pageFact,
  };
}

/**
 * The query parameters for the candidates that share one fact with a candidate, whatever their
 * assessment, so the list shows every candidate the count on its page counted.
 */
export function toSharedQueryParams(shared: SharedFilter): Readonly<Record<string, string>> {
  return { shared: shared.fact, sharedWith: shared.candidateId, assessment: 'all' };
}

/** Whether the filter differs from the default, so "Clear" has something to clear. */
export function isFilterActive(filter: CandidateFilter): boolean {
  return (
    filter.search.trim() !== '' ||
    filter.brandId !== null ||
    filter.riskLevel !== null ||
    filter.source !== null ||
    filter.matchKind !== null ||
    filter.period !== 'all' ||
    filter.assessment !== DEFAULT_ASSESSMENT_CHOICE ||
    filter.day !== null ||
    filter.scoreBand !== null ||
    filter.tld !== null ||
    filter.shared !== null ||
    filter.pageFact !== null
  );
}

/** A chip for each filter that came with a link from a chart, in a fixed order. */
export function describeLinkedFilters(filter: CandidateFilter): readonly LinkedFilterChip[] {
  const chips: LinkedFilterChip[] = [];
  if (filter.day !== null) {
    chips.push({ key: 'day', label: `First seen ${formatShortDate(filter.day)}` });
  }
  if (filter.scoreBand !== null) {
    const { start, end } = filter.scoreBand;
    chips.push({ key: 'scoreBand', label: `Score ${formatScore(start)}–${formatScore(end)}` });
  }
  if (filter.tld !== null) {
    chips.push({ key: 'tld', label: `Ending .${filter.tld}` });
  }
  return chips;
}

/** Lowercases and undoes defanging, so "example[.]test" and "example.test" find the same names. */
export function normalizeSearch(search: string): string {
  return search.trim().toLowerCase().replaceAll('[.]', '.').replace(/^hxxp/, 'http');
}

function matchesSearch(candidate: CandidateRecord, search: string): boolean {
  const texts = [
    candidate.display_domain_name.replaceAll('[.]', '.'),
    candidate.brand_display_name,
    candidate.matched_text,
  ];
  return texts.some((text) => text.toLowerCase().includes(search));
}

function matchesPageFact(candidate: CandidateRecord, choice: PageFactChoice): boolean {
  const page = candidate.page;
  if (page === null) {
    return false;
  }
  const builders = page.site_builders ?? [];
  switch (choice) {
    case 'instant_redirect':
      return isInstantRedirectToBrand(page.redirects);
    case 'brand_site':
      return page.destination?.kind === 'brand_site';
    case 'default_page':
      return (page.default_page ?? null) !== null;
    case 'app_builder':
      return builders.some((builder) => builder.kind === 'app_builder');
    case 'site_builder':
      return builders.some((builder) => builder.kind !== 'app_builder');
  }
}

function matchesAssessment(candidate: CandidateRecord, choice: AssessmentChoice): boolean {
  const outcome = candidate.assessment.outcome;
  switch (choice) {
    case 'all':
      return true;
    case 'all_but_probably_legitimate':
      return outcome !== 'probably_legitimate';
    default:
      return outcome === choice;
  }
}

/** The candidates that pass every filter; `now` is an ISO timestamp from the clock. */
export function filterCandidates(
  candidates: readonly CandidateRecord[],
  filter: CandidateFilter,
  now: string,
): readonly CandidateRecord[] {
  const search = normalizeSearch(filter.search);
  const earliestSeenAt =
    filter.period === 'all'
      ? null
      : Date.parse(now) - PERIOD_HOURS[filter.period] * MILLISECONDS_PER_HOUR;
  const shared = filter.shared;
  const sharedReference =
    shared === null
      ? null
      : (candidates.find((candidate) => candidate.candidate_id === shared.candidateId) ?? null);
  return candidates.filter(
    (candidate) =>
      (shared === null ||
        (sharedReference !== null && isSharingFact(sharedReference, candidate, shared.fact))) &&
      (filter.brandId === null || candidate.brand_id === filter.brandId) &&
      (filter.riskLevel === null || candidate.risk_level === filter.riskLevel) &&
      (filter.source === null || candidate.sources.includes(filter.source)) &&
      (filter.matchKind === null || candidate.match_kind === filter.matchKind) &&
      (earliestSeenAt === null || Date.parse(candidate.first_seen_at) >= earliestSeenAt) &&
      (filter.day === null || candidate.first_seen_at.startsWith(filter.day)) &&
      (filter.scoreBand === null || isInScoreBand(candidate.risk_score, filter.scoreBand)) &&
      (filter.tld === null || tldOf(candidate.display_domain_name) === filter.tld) &&
      (search === '' || matchesSearch(candidate, search)) &&
      (filter.pageFact === null || matchesPageFact(candidate, filter.pageFact)) &&
      matchesAssessment(candidate, filter.assessment),
  );
}

/**
 * How many registrable domain names the default assessment choice hides: those that pass every
 * other filter only with host names assessed probably legitimate.
 */
export function countHiddenAsLegitimate(
  candidates: readonly CandidateRecord[],
  filter: CandidateFilter,
  now: string,
): number {
  if (filter.assessment !== 'all_but_probably_legitimate') {
    return 0;
  }
  const shown = filterCandidates(candidates, filter, now);
  const withHidden = filterCandidates(candidates, { ...filter, assessment: 'all' }, now);
  return countRegistrableDomainNames(withHidden) - countRegistrableDomainNames(shown);
}

export function describeHiddenLegitimate(count: number): HiddenLegitimateNote | null {
  if (count <= 0) {
    return null;
  }
  return count === 1
    ? { message: '1 that looks legitimate is hidden', actionLabel: 'Show it' }
    : {
        message: `${formatCount(count)} that look legitimate are hidden`,
        actionLabel: 'Show them',
      };
}
