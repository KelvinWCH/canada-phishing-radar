import type {
  AssessmentOutcome,
  AssessmentReasonKind,
  BrandCategory,
  DefaultPageKind,
  JobState,
  MatchKind,
  NameEditKind,
  PageCodeSign,
  PageDestinationKind,
  RedirectMethod,
  RegulatorWarningKind,
  ReviewFinding,
  RiskLevel,
  ScoreSignalKind,
  SightingSource,
  SignalKind,
  SiteBuilder,
  SiteBuilderClue,
  SiteBuilderKind,
  SourceState,
  TimelineEventKind,
} from '../models/site-data.models';
import type { StatusPresentation } from '../models/contract-labels.models';
export const RISK_LEVELS: readonly RiskLevel[] = ['high', 'medium', 'low'];
export const RISK_LEVEL_LABELS: Readonly<Record<RiskLevel, string>> = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};
export const RISK_LEVEL_BAR_COUNTS: Readonly<Record<RiskLevel, number>> = {
  high: 3,
  medium: 2,
  low: 1,
};
export const MATCH_KINDS: readonly MatchKind[] = [
  'typo',
  'homoglyph',
  'combo',
  'brand_in_subdomain',
  'tld_swap',
  'insertion',
  'feed_target',
];
export const MATCH_KIND_LABELS: Readonly<Record<MatchKind, string>> = {
  typo: 'Typo',
  homoglyph: 'Look-alike letters',
  combo: 'Brand + word',
  brand_in_subdomain: 'Brand in subdomain',
  tld_swap: 'Other ending',
  insertion: 'Added characters',
  feed_target: 'Feed target',
};
export const MATCH_KIND_DESCRIPTIONS: Readonly<Record<MatchKind, string>> = {
  typo: 'One or two letters away from the brand name',
  homoglyph: 'Uses letters that look alike, or punycode',
  combo: 'The brand name plus a word such as “login”',
  brand_in_subdomain: 'The brand sits in a subdomain of an unrelated site',
  tld_swap: 'The brand name on a different top-level domain',
  insertion: 'Hyphens or digits added to the brand name',
  feed_target: 'A phishing feed named the brand as the target',
};
export const SIGHTING_SOURCES: readonly SightingSource[] = [
  'certificate_stream',
  'phishunt',
  'openphish',
  'phishtank',
  'phishing_database',
  'crt_sh',
  'certificate_backfill',
];
export const SIGHTING_SOURCE_LABELS: Readonly<Record<SightingSource, string>> = {
  certificate_stream: 'Certificates',
  phishunt: 'Phishunt',
  openphish: 'OpenPhish',
  phishtank: 'PhishTank',
  phishing_database: 'Phishing.Database',
  crt_sh: 'crt.sh',
  certificate_backfill: 'Certificates, backfill',
};
export const REVIEW_FINDING_LABELS: Readonly<Record<ReviewFinding, string>> = {
  impersonation: 'Imitates the brand',
  squat: 'Squats on the name',
  unrelated_owner: 'Unrelated owner',
  brand_own: "The brand's own name",
  catch_all: 'Catch-all certificate',
  supplier: "A supplier's name",
  other_abuse: 'Aimed at others',
};
export const SIGNAL_KIND_LABELS: Readonly<Record<SignalKind, string>> = {
  certificate: 'Shared certificate',
  ip: 'Same IP',
  asn_day: 'Network + day',
  page_title: 'Page title',
  page_hash: 'Page fingerprint',
  registrar_pattern: 'Registrar pattern',
};
export const SIGNAL_KIND_ICONS: Readonly<Record<SignalKind, string>> = {
  certificate: 'pi pi-lock',
  ip: 'pi pi-server',
  asn_day: 'pi pi-calendar',
  page_title: 'pi pi-file',
  page_hash: 'pi pi-clone',
  registrar_pattern: 'pi pi-id-card',
};
export const SIGNAL_KIND_MEANINGS: Readonly<Record<SignalKind, string>> = {
  certificate: 'These names are covered by the same TLS certificate.',
  ip: 'These names are hosted at the same IP address, outside any shared content network.',
  asn_day: 'These names are hosted on the same network and were registered on the same day.',
  page_title: 'The pages captured for these names have the same title.',
  page_hash: 'The pages captured for these names look the same: their fingerprints match.',
  registrar_pattern:
    'These names were registered through the same registrar, imitate the same brand the same way, and have the same ending.',
};
export const BRAND_CATEGORY_LABELS: Readonly<Record<BrandCategory, string>> = {
  bank: 'Bank',
  investing: 'Investing',
  payments: 'Payments',
  fintech: 'Fintech',
  credit_union: 'Credit union',
  government: 'Government',
};
export const REGULATOR_WARNING_KIND_LABELS: Readonly<Record<RegulatorWarningKind, string>> = {
  investor_warning: 'Investor warning',
  investor_alert: 'Investor alert',
};
export const JOB_STATE_PRESENTATION: Readonly<Record<JobState, StatusPresentation>> = {
  ok: { label: 'OK', tone: 'good', icon: 'pi pi-check-circle' },
  failed: { label: 'Failed', tone: 'critical', icon: 'pi pi-times-circle' },
  running: { label: 'Running', tone: 'active', icon: 'pi pi-sync' },
  never: { label: 'Not run', tone: 'neutral', icon: 'pi pi-minus-circle' },
};
export const SOURCE_STATE_PRESENTATION: Readonly<Record<SourceState, StatusPresentation>> = {
  ok: { label: 'OK', tone: 'good', icon: 'pi pi-check-circle' },
  failed: { label: 'Failed', tone: 'critical', icon: 'pi pi-times-circle' },
  skipped: { label: 'Skipped', tone: 'warning', icon: 'pi pi-forward' },
  never: { label: 'Not fetched', tone: 'neutral', icon: 'pi pi-minus-circle' },
};
export const PASSED_PRESENTATION: StatusPresentation = {
  label: 'Passed',
  tone: 'good',
  icon: 'pi pi-check-circle',
};
export const FAILED_PRESENTATION: StatusPresentation = {
  label: 'Failed',
  tone: 'critical',
  icon: 'pi pi-times-circle',
};
export const ASSESSMENT_OUTCOMES: readonly AssessmentOutcome[] = [
  'phishing_signs',
  'unclear',
  'probably_legitimate',
];
export const ASSESSMENT_OUTCOME_PRESENTATION: Readonly<
  Record<AssessmentOutcome, StatusPresentation>
> = {
  phishing_signs: {
    label: 'Signs of phishing',
    tone: 'critical',
    icon: 'pi pi-exclamation-triangle',
  },
  probably_legitimate: { label: 'Probably legitimate', tone: 'good', icon: 'pi pi-check-circle' },
  unclear: { label: 'Unclear', tone: 'neutral', icon: 'pi pi-question-circle' },
};
export const ASSESSMENT_DIRECTION_PRESENTATION: Readonly<
  Record<AssessmentOutcome, StatusPresentation>
> = {
  phishing_signs: {
    label: 'Sign of phishing',
    tone: 'critical',
    icon: 'pi pi-arrow-up-right',
  },
  probably_legitimate: {
    label: 'Sign of a legitimate site',
    tone: 'good',
    icon: 'pi pi-arrow-down-right',
  },
  unclear: { label: 'Note', tone: 'neutral', icon: 'pi pi-minus' },
};
export const ASSESSMENT_REASON_KIND_LABELS: Readonly<Record<AssessmentReasonKind, string>> = {
  reported_by_feed: 'Phishing feed',
  named_in_regulator_warning: 'Regulator warning',
  newly_registered: 'New registration',
  embeds_official_domain_name: 'Brand address inside',
  brand_named_free_site: 'Brand-named free site',
  brand_sign_in_page: 'Brand sign-in page',
  form_posts_elsewhere: 'Form posts elsewhere',
  phishing_warning_page: 'Phishing warning page',
  brand_only_in_subdomain: 'Only in a subdomain',
  host_on_parked_site: 'Parked site for sale',
  not_registered: 'Not registered',
  brand_protection_registrar: 'Brand-protection registrar',
  long_registered: 'Long registration',
  sends_to_brand_site: 'Leads to the brand',
  page_names_its_site: 'Page names its site',
  lure_word_beside_brand: 'Lure word',
  registration_unknown: 'No registration date',
  not_captured: 'Not captured',
};

export const SCORE_SIGNAL_KINDS: readonly ScoreSignalKind[] = [
  'reported_by_feed',
  'named_in_regulator_warning',
  'phishing_warning_page',
  'registered_within_a_week',
  'registered_within_90_days',
  'shares_with_reported_name',
  'shares_with_new_name',
  'looks_like_the_brand',
  'long_registered',
  'old_swap_or_subdomain',
  'product_word_without_brand',
  'leads_to_brand_site_and_old',
  'host_on_parked_site',
  'not_registered',
  'brand_protection_registrar',
  'shares_certificate_with_brand_held_name',
];
export const SCORE_SIGNAL_KIND_LABELS: Readonly<Record<ScoreSignalKind, string>> = {
  reported_by_feed: 'Reported by a phishing feed',
  named_in_regulator_warning: 'Named in a regulator warning',
  phishing_warning_page: 'Replaced by a phishing warning',
  registered_within_a_week: 'Registered within a week',
  registered_within_90_days: 'Registered within 90 days',
  shares_with_reported_name: 'Shares a server or record with a reported name',
  shares_with_new_name: 'Shares a server or record with a new name',
  looks_like_the_brand: 'Page looks like the brand',
  long_registered: 'Registered long ago',
  old_swap_or_subdomain: 'Old name, brand on another ending or in a subdomain',
  product_word_without_brand: 'Product word without the brand',
  leads_to_brand_site_and_old: 'Old name that leads to the brand',
  host_on_parked_site: 'Host on a parked site',
  not_registered: 'Not registered',
  brand_protection_registrar: 'Brand-protection registrar',
  shares_certificate_with_brand_held_name: 'Certificate shared with the brand’s own names',
};
export const PAGE_DESTINATION_KIND_LABELS: Readonly<Record<PageDestinationKind, string>> = {
  own_site: 'This same site',
  brand_site: 'The brand’s own site',
  other_site: 'Another site',
};
export const DEFAULT_PAGE_KIND_LABELS: Readonly<Record<DefaultPageKind, string>> = {
  server_default: 'Server default page',
  placeholder: 'Placeholder page',
  parked: 'Parked or for sale',
  suspended: 'Suspended site',
  error: 'Error page',
  browser_check: 'Bot check or block page',
  phishing_warning: 'Phishing warning',
  shared_sign_in: 'Hosting provider’s sign-in page',
};
export const DEFAULT_PAGE_KIND_IN_WORDS: Readonly<Record<DefaultPageKind, string>> = {
  server_default: 'a server’s default page',
  placeholder: 'a placeholder page',
  parked: 'a parking or for-sale page',
  suspended: 'a suspended site’s page',
  error: 'an error page',
  browser_check: 'a bot check or block page',
  phishing_warning: 'a phishing warning',
  shared_sign_in: 'a hosting provider’s sign-in page',
};
export const SITE_BUILDER_LABELS: Readonly<Record<SiteBuilder, string>> = {
  lovable: 'Lovable',
  v0: 'v0',
  bolt: 'Bolt',
  base44: 'Base44',
  replit: 'Replit',
  gumloop: 'Gumloop',
  wix: 'Wix',
  squarespace: 'Squarespace',
  wordpress: 'WordPress',
  webflow: 'Webflow',
  framer: 'Framer',
  shopify: 'Shopify',
  tilda: 'Tilda',
  godaddy: 'GoDaddy site builder',
  next_starter: 'Next.js starter',
  vite_starter: 'Vite starter',
  react_starter: 'Create React App starter',
};
export const SITE_BUILDER_KIND_LABELS: Readonly<Record<SiteBuilderKind, string>> = {
  app_builder: 'AI app builder',
  site_builder: 'Site builder',
  starter_template: 'Starter template, unchanged',
};
export const SITE_BUILDER_CLUE_LABELS: Readonly<Record<SiteBuilderClue, string>> = {
  page_code: 'marks in its code',
  loaded_files: 'files from the builder’s hosts',
  address: 'the builder’s hosting address',
  title: 'the builder’s default title',
};
export const REDIRECT_METHOD_LABELS: Readonly<Record<RedirectMethod, string>> = {
  http: 'Server redirect',
  page: 'The page sent it on',
};
export const PAGE_CODE_SIGNS: readonly PageCodeSign[] = [
  'sends_to_chat_app',
  'asks_for_card_number',
  'asks_for_one_time_code',
  'blocks_right_click',
  'hides_its_code',
  'checks_for_automation',
  'hides_from_search_engines',
];
export const PAGE_CODE_SIGN_LABELS: Readonly<Record<PageCodeSign, string>> = {
  sends_to_chat_app: 'Sends to a chat app',
  asks_for_card_number: 'Asks for a card number',
  asks_for_one_time_code: 'Asks for a one-time code',
  blocks_right_click: 'Blocks right-click',
  hides_its_code: 'Hides its code',
  checks_for_automation: 'Checks for automated browsers',
  hides_from_search_engines: 'Hides from search engines',
};
export const PAGE_CODE_SIGN_DESCRIPTIONS: Readonly<Record<PageCodeSign, string>> = {
  sends_to_chat_app:
    'Its code holds a Telegram bot or Discord webhook address, where phishing kits often send what is typed.',
  asks_for_card_number:
    'It has a box for a card’s number, security code or expiry date. Canadian banks’ own sign-in pages ask for a client card number too.',
  asks_for_one_time_code: 'It has a box for a one-time code, such as one sent by text message.',
  blocks_right_click: 'It turns off the right-click menu, which makes its code harder to look at.',
  hides_its_code: 'A script decodes hidden code and runs it.',
  checks_for_automation:
    'A script checks whether the browser is automated, as kits do to show scanners a harmless page.',
  hides_from_search_engines: 'It asks search engines not to list it.',
};
export const PAGE_CODE_SIGN_ICONS: Readonly<Record<PageCodeSign, string>> = {
  sends_to_chat_app: 'pi pi-send',
  asks_for_card_number: 'pi pi-credit-card',
  asks_for_one_time_code: 'pi pi-mobile',
  blocks_right_click: 'pi pi-ban',
  hides_its_code: 'pi pi-eye-slash',
  checks_for_automation: 'pi pi-desktop',
  hides_from_search_engines: 'pi pi-search-minus',
};
export const NAME_EDIT_KIND_LABELS: Readonly<Record<NameEditKind, string>> = {
  registrable_domain_name: 'Without subdomains',
  without_phishing_words: 'Without phishing words',
  without_digits_and_hyphens: 'Without digits and hyphens',
  dot_com: 'Ending in .com',
  without_brand_word: 'Without the brand word',
};
export const TIMELINE_EVENT_KIND_LABELS: Readonly<Record<TimelineEventKind, string>> = {
  first_seen: 'First seen',
  seen_by_another_source: 'Also seen',
  reported_by_feed: 'Reported by a feed',
  registered: 'Registered',
  certificate_issued: 'Certificate issued',
  page_scanned: 'Page scanned by urlscan.io',
  page_captured: 'Page captured in the sandbox',
  scored: 'Name scored',
  risk_level_changed: 'Name level changed',
  named_in_regulator_warning: 'Named in a regulator warning',
};
