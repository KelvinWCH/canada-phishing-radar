import type {
  ConfusionCounts,
  LiveModelCheck,
  ReviewDay,
  ReviewsFile,
  ReviewsFineTuning,
} from '../models/site-data.models';

const FIRST_DAY = Date.UTC(2026, 10, 10);
const DAY_MILLISECONDS = 86_400_000;

function counts(
  truePositives: number,
  falsePositives: number,
  falseNegatives: number,
  trueNegatives: number,
): ConfusionCounts {
  return {
    true_positives: truePositives,
    false_positives: falsePositives,
    false_negatives: falseNegatives,
    true_negatives: trueNegatives,
  };
}

export function buildLiveModelCheck(overrides: Partial<LiveModelCheck> = {}): LiveModelCheck {
  return {
    model_version: 'risk-model-test',
    names: 18,
    real_lookalike_names: 6,
    pr_auc: 0.3,
    roc_auc: 0.55,
    high: counts(5, 10, 1, 2),
    high_or_medium: counts(6, 11, 0, 1),
    registrable_domain_names: 12,
    real_lookalike_registrable_domain_names: 6,
    high_by_registrable_domain: counts(5, 5, 1, 1),
    high_or_medium_by_registrable_domain: counts(6, 6, 0, 0),
    ...overrides,
  };
}

export function buildReviewsFineTuning(
  overrides: Partial<ReviewsFineTuning> = {},
): ReviewsFineTuning {
  const fineTuned = buildLiveModelCheck({
    model_version: 'risk-model-test-tuned',
    pr_auc: 0.8,
    roc_auc: 0.9,
    high: counts(4, 1, 2, 11),
    high_or_medium: counts(5, 3, 1, 9),
  });
  return {
    base_model_version: 'risk-model-test',
    model_version: 'risk-model-test-tuned',
    reviewed_names: 18,
    left_out_names: 4,
    left_out_findings: ['brand_own', 'catch_all', 'supplier'],
    real_lookalike_names: 6,
    ordinary_names: 400,
    replay_rows: 1_200,
    boosting_rounds: 200,
    fold_count: 5,
    out_of_fold: {
      held_out: 'Every reviewed name, judged by a model fine-tuned without it',
      base: buildLiveModelCheck(),
      fine_tuned: fineTuned,
    },
    holdout: null,
    ...overrides,
  };
}

function day(index: number, candidates: number, backfill: number, real: number): ReviewDay {
  return {
    date: new Date(FIRST_DAY + index * DAY_MILLISECONDS).toISOString().slice(0, 10),
    candidates,
    certificate_backfill_candidates: backfill,
    verdicts: { real_lookalike: real, false_alarm: 0, undetermined: 0 },
  };
}

export function buildReviewsFile(overrides: Partial<ReviewsFile> = {}): ReviewsFile {
  const days = Array.from({ length: 30 }, (_, index) => day(index, 0, 0, 0));
  days[17] = day(17, 8, 6, 2);
  days[29] = day(29, 4, 0, 1);
  return {
    generated_at: '2026-12-09T05:00:00Z',
    model_version: 'risk-model-test',
    reviewers: ['Checked by hand against the stored evidence'],
    first_reviewed_on: '2026-12-08',
    last_reviewed_on: '2026-12-09',
    names: { real_lookalike: 6, false_alarm: 12, undetermined: 2 },
    registrable_domain_names: { real_lookalike: 6, false_alarm: 6, undetermined: 1 },
    published_names: 15,
    findings: [
      {
        finding: 'impersonation',
        verdict: 'real_lookalike',
        names: 4,
        registrable_domain_names: 4,
      },
      { finding: 'squat', verdict: 'real_lookalike', names: 2, registrable_domain_names: 2 },
      { finding: 'brand_own', verdict: 'false_alarm', names: 8, registrable_domain_names: 2 },
      {
        finding: 'unrelated_owner',
        verdict: 'false_alarm',
        names: 4,
        registrable_domain_names: 4,
      },
    ],
    is_score_combined: false,
    published_levels: [
      { risk_level: 'high', verdicts: { real_lookalike: 5, false_alarm: 8, undetermined: 1 } },
      { risk_level: 'low', verdicts: { real_lookalike: 0, false_alarm: 1, undetermined: 0 } },
    ],
    name_levels: [
      { risk_level: 'high', verdicts: { real_lookalike: 4, false_alarm: 3, undetermined: 0 } },
      { risk_level: 'medium', verdicts: { real_lookalike: 1, false_alarm: 6, undetermined: 1 } },
    ],
    days,
    fine_tuning: null,
    ...overrides,
  };
}
