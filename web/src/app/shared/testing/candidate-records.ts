import type {
  AssessmentOutcome,
  AssessmentRecord,
  CandidateDetailRecord,
  CandidateRecord,
  CombinedScoreRecord,
  NameVariantRecord,
  ResemblanceMapRecord,
  ScoreBreakdownRecord,
  VisualCheckRecord,
} from '../models/site-data.models';

/** An assessment with one reason pointing to its own outcome, or none for "unclear". */
export function buildAssessment(outcome: AssessmentOutcome = 'unclear'): AssessmentRecord {
  switch (outcome) {
    case 'phishing_signs':
      return {
        outcome,
        reasons: [
          {
            kind: 'newly_registered',
            points_to: 'phishing_signs',
            detail: 'Registered on 2026-12-08, 1 day before we first saw it',
          },
        ],
      };
    case 'probably_legitimate':
      return {
        outcome,
        reasons: [
          {
            kind: 'brand_only_in_subdomain',
            points_to: 'probably_legitimate',
            detail: 'The brand appears only in a subdomain of staffportal[.]example',
          },
          {
            kind: 'long_registered',
            points_to: 'probably_legitimate',
            detail: 'Registered on 2018-08-04, 8 years before we first saw it',
          },
        ],
      };
    case 'unclear':
      return {
        outcome,
        reasons: [{ kind: 'not_captured', points_to: 'unclear', detail: 'No page capture yet' }],
      };
  }
}

/** A combined score: a medium name score raised by a registration within a week. */
export function buildCombinedScoreRecord(
  overrides: Partial<CombinedScoreRecord> = {},
): CombinedScoreRecord {
  return {
    name_score: 0.4,
    name_level: 'medium',
    start_log_odds: -0.4055,
    signals: [
      {
        kind: 'registered_within_a_week',
        push: 2.5,
        detail: 'Registered on 2026-12-06, 2 days before we first saw it',
      },
    ],
    ...overrides,
  };
}

export function buildCandidateRecord(overrides: Partial<CandidateRecord> = {}): CandidateRecord {
  return {
    candidate_id: '0123456789ab',
    display_domain_name: 'polarpay-login[.]example',
    is_internationalized: false,
    brand_id: 'polarpay',
    brand_display_name: 'PolarPay',
    match_kind: 'combo',
    matched_text: 'polarpay',
    risk_score: 0.72,
    risk_level: 'medium',
    reasons: [{ feature: 'domain_age_days', label: 'Registered 2 days ago', contribution: 0.4 }],
    assessment: buildAssessment(),
    first_seen_at: '2026-12-08T12:00:00Z',
    last_seen_at: '2026-12-08T18:00:00Z',
    sources: ['certificate_stream'],
    sighting_count: 3,
    reported_url_count: 0,
    example_urls: [],
    sightings_by_day: [{ date: '2026-12-08', count: 3 }],
    campaign_id: null,
    registration: null,
    hosting: null,
    certificate: null,
    page: null,
    regulator_warning_ids: [],
    ...overrides,
  };
}

/**
 * The breakdown of `buildCandidateRecord()`'s score for polarpay-login.example: the pushes add up
 * to `raw_value - base_value`, the logistic function of `raw_value` is `uncalibrated_score`, and
 * the spans count code points of the name before defanging.
 */
export function buildScoreBreakdown(
  overrides: Partial<ScoreBreakdownRecord> = {},
): ScoreBreakdownRecord {
  return {
    model_version: 'risk-model-test',
    scale: 'log_odds',
    base_value: -1.85,
    raw_value: 0.97,
    uncalibrated_score: 0.7251,
    score: 0.72,
    contributions: [
      {
        feature: 'brand_similarity',
        label: 'Contains PolarPay',
        contribution: 1.6,
        spans: [{ start: 0, end: 8 }],
      },
      {
        feature: 'phishing_word_count',
        label: '1 phishing word',
        contribution: 0.9,
        spans: [{ start: 9, end: 14 }],
      },
      {
        feature: 'brand_with_phishing_word',
        label: 'Brand beside a phishing word',
        contribution: 0.5,
        spans: [
          { start: 0, end: 8 },
          { start: 9, end: 14 },
        ],
      },
      {
        feature: 'top_level_domain',
        label: 'Ends in .example',
        contribution: -0.3,
        spans: [{ start: 15, end: 22 }],
      },
      {
        feature: 'hyphen_count',
        label: '1 hyphen',
        contribution: 0.12,
        spans: [{ start: 8, end: 9 }],
      },
      { feature: 'name_length', label: '22 characters', contribution: 0, spans: [] },
    ],
    ...overrides,
  };
}

export function buildNameVariant(overrides: Partial<NameVariantRecord> = {}): NameVariantRecord {
  return {
    edit_kind: 'without_phishing_words',
    display_domain_name: 'polarpay[.]example',
    risk_score: 0.41,
    risk_level: 'low',
    ...overrides,
  };
}

/** The candidate page's detail for `buildCandidateRecord()`. */
export function buildCandidateDetailRecord(
  overrides: Partial<CandidateDetailRecord> = {},
): CandidateDetailRecord {
  return {
    candidate_id: '0123456789ab',
    score_breakdown: buildScoreBreakdown(),
    name_variants: [
      buildNameVariant(),
      buildNameVariant({
        edit_kind: 'without_digits_and_hyphens',
        display_domain_name: 'polarpaylogin[.]example',
        risk_score: 0.66,
        risk_level: 'medium',
      }),
      buildNameVariant({
        edit_kind: 'dot_com',
        display_domain_name: 'polarpay-login[.]com',
        risk_score: 0.7,
        risk_level: 'medium',
      }),
      buildNameVariant({
        edit_kind: 'without_brand_word',
        display_domain_name: 'login[.]example',
        risk_score: 0.08,
        risk_level: 'low',
      }),
    ],
    timeline: [
      {
        kind: 'scored',
        occurred_on: '2026-12-08',
        occurred_at: '2026-12-08T12:05:00Z',
        source: null,
        risk_level: 'medium',
        model_version: 'risk-model-test',
        regulator_warning_id: null,
      },
      {
        kind: 'first_seen',
        occurred_on: '2026-12-08',
        occurred_at: '2026-12-08T12:00:00Z',
        source: 'certificate_stream',
        risk_level: null,
        model_version: null,
        regulator_warning_id: null,
      },
    ],
    visual_check: null,
    ...overrides,
  };
}

/**
 * An 8 by 5 map of a sign-in page: the header at the top left carries most of the resemblance, the
 * card below it some, one part at the bottom right looks unlike the brand's page.
 */
export function buildResemblanceMap(
  overrides: Partial<ResemblanceMapRecord> = {},
): ResemblanceMapRecord {
  const similarityDrops = Array.from({ length: 40 }, () => 0.002);
  similarityDrops[0] = 0.0824;
  similarityDrops[1] = 0.0451;
  similarityDrops[10] = 0.0213;
  similarityDrops[39] = -0.0125;
  return { column_count: 8, row_count: 5, similarity_drops: similarityDrops, ...overrides };
}

/**
 * The brand matcher's look at `buildCandidateRecord()`'s screenshot: it looks like PolarPay, 1.9
 * points over the 76.2% it needed (the closest ordinary page, 61.2%, plus 15 points).
 */
export function buildVisualCheck(overrides: Partial<VisualCheckRecord> = {}): VisualCheckRecord {
  return {
    checked_at: '2026-12-08T13:00:00Z',
    matcher_version: 'clip-b32-test',
    is_match: true,
    brands: [
      {
        brand_id: 'polarpay',
        similarity: 0.781,
        reference_page: {
          shows: 'Sign-in page',
          urlscan_result_url: 'https://urlscan.io/result/00000000-0000-4000-8000-000000000101/',
        },
      },
      {
        brand_id: 'northwind',
        similarity: 0.652,
        reference_page: {
          shows: 'Home page',
          urlscan_result_url: 'https://urlscan.io/result/00000000-0000-4000-8000-000000000102/',
        },
      },
      { brand_id: 'lumen-bank', similarity: 0.6, reference_page: null },
    ],
    other_brand_count: 0,
    unbranded_similarity: 0.612,
    required_similarity: 0.762,
    thresholds: {
      min_similarity: 0.75,
      min_margin_over_unbranded: 0.15,
      min_margin_over_next_brand: 0.08,
    },
    resemblance_map: buildResemblanceMap(),
    ...overrides,
  };
}
