import type { Period, AssessmentChoice, PageFactChoice } from '../models/candidate-filter.models';
export const PERIODS = ['24h', '7d', '30d', 'all'] as const;
export const PERIOD_LABELS: Readonly<Record<Period, string>> = {
  '24h': '24 h',
  '7d': '7 d',
  '30d': '30 d',
  all: 'All',
};
export const DEFAULT_ASSESSMENT_CHOICE: AssessmentChoice = 'all_but_probably_legitimate';
export const PAGE_FACT_CHOICES = [
  'instant_redirect',
  'brand_site',
  'default_page',
  'app_builder',
  'site_builder',
] as const;
export const PAGE_FACT_CHOICE_LABELS: Readonly<Record<PageFactChoice, string>> = {
  instant_redirect: 'Instant redirect to the brand',
  brand_site: 'Ended on the brand’s site',
  default_page: 'Default page',
  app_builder: 'Made with an AI app builder',
  site_builder: 'Made with a site builder or template',
};
export const ASSESSMENT_CHOICE_LABELS: Readonly<Record<AssessmentChoice, string>> = {
  all_but_probably_legitimate: 'All but probably legitimate',
  phishing_signs: 'Signs of phishing',
  unclear: 'Unclear',
  probably_legitimate: 'Probably legitimate',
  all: 'All assessments',
};
