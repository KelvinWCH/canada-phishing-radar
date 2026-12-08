import type {
  CalibrationBandRecord,
  ModelFile,
  ModelInsightsFile,
  ModelMetrics,
  OverviewFile,
  RiskLevel,
  ThresholdCountsRecord,
} from '../models/site-data.models';

const TEST_METRICS: ModelMetrics = {
  pr_auc: 0.9,
  roc_auc: 0.95,
  precision_at_100: 0.98,
  recall_at_precision_90: 0.6,
  brier: 0.06,
};

export function buildModelFile(overrides: Partial<ModelFile> = {}): ModelFile {
  return {
    model_version: 'risk-model-test',
    trained_at: '2026-12-08T23:00:00Z',
    description: 'A fictional model for tests.',
    tree_count: 300,
    training_rows: 1_000,
    positive_rows: 300,
    feature_count: 19,
    training_parameters: {
      seed: 7,
      tranco_row_limit: 250_000,
      num_threads: 3,
      boosting_rounds: 300,
      num_leaves: 31,
      learning_rate: 0.05,
      min_data_in_leaf: 40,
      feature_fraction: 0.9,
      bagging_fraction: 0.8,
      lambda_l2: 1,
      top_level_domain_min_count: 50,
      max_top_level_domains: 100,
      validation_share: 0.15,
      test_share: 0.15,
    },
    metrics: TEST_METRICS,
    validation_metrics: { ...TEST_METRICS, pr_auc: 0.9031, recall_at_precision_90: 0.62 },
    uncalibrated_metrics: { ...TEST_METRICS, pr_auc: 0.9102, brier: 0.0712 },
    baselines: [
      {
        name: 'Rules only',
        metrics: {
          pr_auc: 0.6,
          roc_auc: 0.75,
          precision_at_100: 0.9,
          recall_at_precision_90: 0.3,
          brier: 0.15,
        },
      },
      {
        name: 'Logistic regression',
        metrics: {
          pr_auc: 0.85,
          roc_auc: 0.92,
          precision_at_100: 0.97,
          recall_at_precision_90: 0.5,
          brier: 0.08,
        },
      },
    ],
    thresholds: { high: 0.8, medium: 0.5 },
    threshold_checks: [
      {
        level: 'high',
        threshold: 0.8,
        target_precision: 0.9,
        validation_precision: 0.9,
        validation_recall: 0.62,
        test_precision: 0.9,
        test_recall: 0.6,
        test_confusion_counts: {
          true_positives: 36,
          false_positives: 4,
          false_negatives: 24,
          true_negatives: 136,
        },
      },
      {
        level: 'medium',
        threshold: 0.5,
        target_precision: 0.7,
        validation_precision: 0.72,
        validation_recall: 0.81,
        test_precision: 0.7059,
        test_recall: 0.8,
        test_confusion_counts: {
          true_positives: 48,
          false_positives: 20,
          false_negatives: 12,
          true_negatives: 120,
        },
      },
    ],
    pr_curve: [
      { recall: 0.5, precision: 0.97 },
      { recall: 1, precision: 0.3 },
    ],
    calibration: [{ predicted: 0.5, observed: 0.48, count: 100 }],
    feature_importance: [
      { feature: 'free_hosting_suffix', label: 'Free hosting', mean_abs_contribution: 0.7 },
      { feature: 'name_length', label: 'Name length', mean_abs_contribution: 0.4 },
    ],
    data_sources: [
      { name: 'PhiUSIIL phishing URLs', license: 'CC BY 4.0', rows: 100 },
      { name: 'PhiUSIIL legitimate URLs', license: 'CC BY 4.0', rows: 700 },
      { name: 'Phishing feeds', license: "Each feed's own terms", rows: 200 },
    ],
    source_row_counts: [
      {
        source: 'phiusiil',
        license: 'CC BY 4.0',
        rows_read: 900,
        ip_hosts_skipped: 10,
        unparseable_rows_skipped: 5,
        public_suffix_names_skipped: 3,
        official_domain_names_dropped: 2,
        conflicting_rows_dropped: 20,
        duplicate_rows_dropped: 60,
        phishing_rows_kept: 100,
        legitimate_rows_kept: 700,
      },
      {
        source: 'phishing_feeds',
        license: "Each feed's own terms",
        rows_read: 250,
        ip_hosts_skipped: 0,
        unparseable_rows_skipped: 0,
        public_suffix_names_skipped: 0,
        official_domain_names_dropped: 0,
        conflicting_rows_dropped: 10,
        duplicate_rows_dropped: 40,
        phishing_rows_kept: 200,
        legitimate_rows_kept: 0,
      },
    ],
    conflicting_registrable_domain_names: 12,
    host_mismatch_count: 3,
    split_row_counts: [
      { split: 'train', rows: 600, phishing_rows: 180 },
      { split: 'validation', rows: 200, phishing_rows: 60 },
      { split: 'test', rows: 200, phishing_rows: 60 },
    ],
    input_files: [
      { file_name: 'phiusiil.zip', sha256: '0a639fd03aea'.padEnd(64, '0') },
      { file_name: 'feed-domain-names.txt', sha256: '12625b99715f'.padEnd(64, 'f') },
    ],
    tranco_list_id: 'TEST1',
    ...overrides,
  };
}

/** An overview.json with only what the Model page reads filled in. */
export function buildOverviewFile(overrides: Partial<OverviewFile> = {}): OverviewFile {
  return {
    generated_at: '2026-12-09T05:00:00Z',
    window_days: 30,
    totals: {
      candidates: 32,
      high: 3,
      medium: 7,
      low: 22,
      phishing_signs: 20,
      probably_legitimate: 2,
      unclear: 10,
      new_24h: 5,
      high_24h: 1,
      brands_targeted: 4,
      campaigns: 2,
      reported_urls_24h: 6_000,
      certificates_24h: 1_400_000,
    },
    daily: [],
    by_brand: [],
    by_match_kind: [],
    by_source: [],
    by_tld: [],
    score_histogram: [
      { bucket_start: 0, bucket_end: 0.5, candidates: 22 },
      { bucket_start: 0.5, bucket_end: 1, candidates: 10 },
    ],
    newest_high: [],
    ...overrides,
  };
}

const PHISHING_TEST_SCORES = Array.from({ length: 40 }, (_, index) => 0.5 + index / 80);
const LEGITIMATE_TEST_SCORES = Array.from({ length: 60 }, (_, index) => index / 120);
const HISTOGRAM_BIN_COUNT = 50;
const LEVELS: readonly RiskLevel[] = ['high', 'medium', 'low'];

function countAtOrAbove(scores: readonly number[], threshold: number): number {
  return scores.filter((score) => score >= threshold).length;
}

function scoreHistogram(scores: readonly number[]): number[] {
  const counts = Array.from({ length: HISTOGRAM_BIN_COUNT }, () => 0);
  for (const score of scores) {
    const index = Math.min(Math.floor(score * HISTOGRAM_BIN_COUNT), HISTOGRAM_BIN_COUNT - 1);
    counts[index] = (counts[index] ?? 0) + 1;
  }
  return counts;
}

function thresholdCounts(threshold: number): ThresholdCountsRecord {
  const truePositives = countAtOrAbove(PHISHING_TEST_SCORES, threshold);
  const falsePositives = countAtOrAbove(LEGITIMATE_TEST_SCORES, threshold);
  return {
    threshold,
    true_positives: truePositives,
    false_positives: falsePositives,
    false_negatives: PHISHING_TEST_SCORES.length - truePositives,
    true_negatives: LEGITIMATE_TEST_SCORES.length - falsePositives,
  };
}

function calibrationBand(band: number): CalibrationBandRecord {
  const scoreFrom = band / 10;
  const scoreTo = (band + 1) / 10;
  const isInBand = (score: number): boolean =>
    score >= scoreFrom && (score < scoreTo || band === 9);
  const phishing = PHISHING_TEST_SCORES.filter(isInBand);
  const legitimate = LEGITIMATE_TEST_SCORES.filter(isInBand);
  const rows = phishing.length + legitimate.length;
  const total = [...phishing, ...legitimate].reduce((sum, score) => sum + score, 0);
  return {
    score_from: scoreFrom,
    score_to: scoreTo,
    rows,
    phishing_share: rows === 0 ? null : Math.round((phishing.length / rows) * 10_000) / 10_000,
    mean_score: rows === 0 ? null : Math.round((total / rows) * 10_000) / 10_000,
    example_names: rows === 0 ? [] : [`example-${String(band)}[.]test`],
  };
}

/** A model-insights.json for risk-model-test whose counts all come from the 100 scores above. */
export function buildModelInsightsFile(
  overrides: Partial<ModelInsightsFile> = {},
): ModelInsightsFile {
  return {
    generated_at: '2026-12-09T05:00:00Z',
    test_split: {
      model_version: 'risk-model-test',
      test_rows: PHISHING_TEST_SCORES.length + LEGITIMATE_TEST_SCORES.length,
      test_phishing_rows: PHISHING_TEST_SCORES.length,
      high_threshold: 0.85,
      medium_threshold: 0.6,
      threshold_sample: [
        {
          display_domain_name: 'polarpay-login[.]test',
          is_phishing: true,
          source: 'phishing_feeds',
          score: 0.9875,
          reasons: [{ feature: 'brand_similarity', label: 'Close to a brand', contribution: 2.1 }],
        },
        {
          display_domain_name: 'harbour-museum[.]example',
          is_phishing: false,
          source: 'tranco',
          score: 0.05,
          reasons: [],
        },
      ],
      counts_by_threshold: Array.from({ length: 101 }, (_, step) => thresholdCounts(step / 100)),
      calibration_bands: Array.from({ length: 10 }, (_, band) => calibrationBand(band)),
      segments: [
        {
          kind: 'label_count',
          segment: '2',
          rows: 90,
          phishing_rows: 35,
          is_measurable: true,
          precision_at_high: 1,
          recall_at_high: 0.3429,
          false_positive_rate_at_high: 0,
        },
        {
          kind: 'label_count',
          segment: '4+',
          rows: 10,
          phishing_rows: 5,
          is_measurable: false,
          precision_at_high: null,
          recall_at_high: null,
          false_positive_rate_at_high: null,
        },
      ],
      legitimate_label_count_limit: 3,
      legitimate_histogram: scoreHistogram(LEGITIMATE_TEST_SCORES),
      phishing_histogram: scoreHistogram(PHISHING_TEST_SCORES),
    },
    live: {
      window_days: 7,
      candidates: 4,
      histogram: scoreHistogram([0.31, 0.62, 0.9, 0.95]),
      without_subdomains: LEVELS.flatMap((level) =>
        LEVELS.map((levelWithoutSubdomains) => ({
          risk_level: level,
          level_without_subdomains: levelWithoutSubdomains,
          candidates: level === 'high' && levelWithoutSubdomains === 'low' ? 1 : 0,
        })),
      ),
    },
    ...overrides,
  };
}
