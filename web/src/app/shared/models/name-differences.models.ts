import type { CodePointSpan } from './name-span.models';

/** How a lookalike's readable name differs from the brand's closest official domain name. */
export interface NameDifferences {
  readonly officialDomainName: string;
  readonly changedSpans: readonly CodePointSpan[];
  readonly omissionPositions: readonly number[];
}

export interface Alignment {
  readonly editCount: number;
  readonly steps: readonly AlignmentStep[];
}

export interface NameRegion {
  readonly start: number;
  readonly characters: readonly string[];
}

export interface OfficialName {
  readonly domainName: string;
  readonly label: readonly string[];
  readonly ending: string;
}

export type AlignmentStep = 'same' | 'swapped' | 'added' | 'left_out';
