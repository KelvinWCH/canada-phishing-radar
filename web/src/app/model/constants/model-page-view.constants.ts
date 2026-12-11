import type { ScoreSignalKind } from '../../shared/models/site-data.models';

export const MODEL_FEATURE_NOTES: Readonly<
  Record<string, { readonly group: string; readonly description: string }>
> = {
  free_hosting_suffix: {
    group: 'Hosting',
    description: 'On a free hosting or site-builder address.',
  },
  label_count: {
    group: 'Shape',
    description: 'Dot-separated parts. Long subdomain chains are common in phishing.',
  },
  top_level_domain: {
    group: 'Ending',
    description: 'The ending, such as .com or .ca. Cheap endings are abused more.',
  },
  name_length: { group: 'Shape', description: 'Characters in the whole name.' },
  main_label_length: {
    group: 'Shape',
    description: 'Characters in the part just before the ending.',
  },
  hyphen_count: {
    group: 'Shape',
    description: 'As in brand-secure-login.',
  },
  name_entropy: {
    group: 'Shape',
    description: 'How random the letters look.',
  },
  digit_count: { group: 'Shape', description: 'Digits anywhere in the name.' },
  longest_consonant_run: {
    group: 'Shape',
    description: 'The longest run of consonants, another sign of made-up text.',
  },
  vowel_ratio: { group: 'Shape', description: 'The share of letters that are vowels.' },
  brand_similarity: {
    group: 'Brand',
    description: 'How close a word is to a brand’s name.',
  },
  phishing_word_count: {
    group: 'Words',
    description: 'Words like login, secure and verify.',
  },
  character_substitutions: {
    group: 'Disguise',
    description: 'Digits standing in for letters inside a word, like 0 for o or 1 for l.',
  },
  punycode: {
    group: 'Disguise',
    description: 'An international name written in its xn-- form.',
  },
  lookalike_letters: {
    group: 'Disguise',
    description: 'Letters from other alphabets that look like Latin ones.',
  },
  brand_with_phishing_word: {
    group: 'Words',
    description: 'A brand word next to a phishing word, as in examplebank-login.',
  },
  brand_in_subdomain: {
    group: 'Brand',
    description: 'Whether the brand word sits only in a subdomain, not in the registered name.',
  },
  mixed_scripts: {
    group: 'Disguise',
    description: 'Latin letters mixed with another alphabet in one label.',
  },
  disguised_brand_word: {
    group: 'Disguise',
    description: 'A brand word that only shows once look-alike characters are swapped back.',
  },
};

export const EXAMPLE_SCORE = 0.5;

export const MADE_UP_EXAMPLE_KIND: ScoreSignalKind = 'registered_within_a_week';

export const MAX_EXAMPLE_ADJUSTMENTS = 2;
export const IMAGE_MATCH_EXAMPLE_COUNT = 3;

export const IMAGE_MATCH_NAMED_BRAND_COUNT = 2;
