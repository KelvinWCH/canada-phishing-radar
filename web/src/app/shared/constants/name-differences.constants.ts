import type { MatchKind } from '../models/site-data.models';
export const DIFFERENCE_MATCH_KINDS: readonly MatchKind[] = [
  'typo',
  'insertion',
  'homoglyph',
  'tld_swap',
];
