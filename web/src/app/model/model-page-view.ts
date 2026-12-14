import type {
  BrandRecord,
  CandidateRecord,
  CombinedScoreFile,
  ScoreSignalKind,
  ModelFile,
  OverviewFile,
  RiskLevel,
  ThresholdCheck,
  Thresholds,
} from '../shared/models/site-data.models';
import { buildScoreSteps as buildCandidateScoreSteps } from '../shared/components/score-steps-view';
import {
  formatCount,
  formatExactCount,
  formatPercent,
  formatScore,
} from '../shared/formats/number-format';
import { formatDate } from '../shared/formats/time-format';
import { levelForScore } from '../shared/charts/score-dot-plot/dot-histogram';
import type {
  AccuracyFigure,
  FeatureRow,
  FeaturesView,
  ImageMatchExample,
  ImageModelView,
  ScoreLevelRow,
  ScoreStepsView,
  WorkedAdjustment,
  WorkedExample,
  WorkedReason,
} from './models/model-page-view.models';
import {
  EXAMPLE_SCORE,
  IMAGE_MATCH_EXAMPLE_COUNT,
  IMAGE_MATCH_NAMED_BRAND_COUNT,
  MADE_UP_EXAMPLE_KIND,
  MAX_EXAMPLE_ADJUSTMENTS,
  MODEL_FEATURE_NOTES,
} from './constants/model-page-view.constants';
import { SCORE_SIGNAL_KIND_LABELS } from '../shared/constants/contract-labels.constants';

const LEVELS: readonly RiskLevel[] = ['high', 'medium', 'low'];

const ADJUSTMENTS_TEXT = 'Each fact beyond the name adds a fixed step, set by hand.';
const FEATURE_ROWS_FIRST_SHOWN = 8;
const MAX_NAME_REASONS = 3;

/** "risk-model-v2", "LightGBM, 500 trees", "19 features", "Trained Dec 11, 2026". */
export function buildModelMeta(model: ModelFile): readonly string[] {
  return [
    model.model_version,
    `LightGBM, ${formatExactCount(model.tree_count)} ${model.tree_count === 1 ? 'tree' : 'trees'}`,
    `${formatExactCount(model.feature_count)} ${model.feature_count === 1 ? 'feature' : 'features'}`,
    `Trained ${formatDate(model.trained_at)}`,
  ];
}

/** The steps from name to published level. */
export function buildScoreSteps(input: {
  readonly model: ModelFile;
  readonly overview: OverviewFile | null;
  readonly combinedScore: CombinedScoreFile | null;
  readonly isScoreCombined: boolean;
}): ScoreStepsView {
  const { model, overview, combinedScore, isScoreCombined } = input;
  if (combinedScore !== null) {
    return {
      factsText:
        `${ADJUSTMENTS_TEXT} Steps add in log-odds, so the same step moves a score near 0.50 ` +
        'more than one near 0 or 1.',
      levels: buildLevelRows(combinedScore.thresholds, overview, COMBINED_LEVEL_MEANINGS),
      unavailableText: overview === null ? 'The latest counts are unavailable right now.' : null,
      example: buildMadeUpExample(combinedScore),
      cutOffs: { ...combinedScore.thresholds },
    };
  }
  if (isScoreCombined) {
    return {
      factsText: ADJUSTMENTS_TEXT,
      levels: [],
      unavailableText: 'The adjustments and the cut-offs can’t be read right now.',
      example: null,
      cutOffs: null,
    };
  }
  return {
    factsText:
      'A LightGBM model reads only the domain name and scores it from 0 to 1. No score adjustment moves it in this publish, so that is the score.',
    levels: buildLevelRows(model.thresholds, overview, NAME_LEVEL_MEANINGS),
    unavailableText: overview === null ? 'The latest counts are unavailable right now.' : null,
    example: null,
    cutOffs: { ...model.thresholds },
  };
}

/**
 * A published candidate whose score shows what adjustments do: High although its name alone is not,
 * from one or two adjustments that all raise it, and a name score inside the limit on the name, so
 * nothing but the adjustments moved it.
 */
export function buildWorkedExample(
  candidates: readonly CandidateRecord[],
  combinedScore: CombinedScoreFile,
): WorkedExample | null {
  const limit = combinedScore.name_log_odds_limit;
  const [lowest, highest] = [logistic(-limit), logistic(limit)];
  const fits = candidates.filter((candidate) => {
    const combined = candidate.combined_score ?? null;
    return (
      combined !== null &&
      candidate.risk_level === 'high' &&
      combined.name_score > lowest &&
      combined.name_score < highest &&
      combined.name_score < combinedScore.thresholds.high &&
      combined.signals.length > 0 &&
      combined.signals.length <= MAX_EXAMPLE_ADJUSTMENTS &&
      combined.signals.every((signal) => signal.push > 0)
    );
  });
  const jumpOf = (candidate: CandidateRecord): number =>
    candidate.risk_score - (candidate.combined_score?.name_score ?? candidate.risk_score);
  const [best] = fits.sort(
    (left, right) =>
      (right.combined_score?.signals.length ?? 0) - (left.combined_score?.signals.length ?? 0) ||
      jumpOf(right) - jumpOf(left) ||
      left.display_domain_name.length - right.display_domain_name.length ||
      left.candidate_id.localeCompare(right.candidate_id),
  );
  const combined = best?.combined_score ?? null;
  if (best === undefined || combined === null) {
    return null;
  }
  const detailByKind = new Map(
    (buildCandidateScoreSteps(best)?.steps ?? []).map((step) => [step.key, step.detail]),
  );
  const nameReasons: WorkedReason[] = [...best.reasons]
    .filter((reason) => reason.contribution !== 0)
    .sort((left, right) => Math.abs(right.contribution) - Math.abs(left.contribution))
    .slice(0, MAX_NAME_REASONS)
    .map((reason) => ({
      label: reason.label,
      direction: reason.contribution < 0 ? 'lowers' : 'raises',
      contributionText: formatLogOdds(reason.contribution),
    }));
  return {
    candidateId: best.candidate_id,
    displayDomainName: best.display_domain_name,
    nameReasons,
    ...buildSum(
      combined.name_score,
      combined.start_log_odds,
      combined.signals,
      best.risk_score,
      detailByKind,
    ),
    level: best.risk_level,
  };
}

function buildMadeUpExample(combinedScore: CombinedScoreFile): WorkedExample | null {
  const raises = [...combinedScore.signals]
    .filter((signal) => signal.push > 0)
    .sort((left, right) => right.push - left.push);
  const signal = raises.find((candidate) => candidate.kind === MADE_UP_EXAMPLE_KIND) ?? raises[0];
  if (signal === undefined) {
    return null;
  }
  const sum = buildSum(EXAMPLE_SCORE, logit(EXAMPLE_SCORE), [signal], null);
  return {
    candidateId: null,
    nameReasons: [],
    displayDomainName: null,
    ...sum,
    level: levelForScore(sum.score, combinedScore.thresholds) ?? 'low',
  };
}

function buildSum(
  nameScore: number,
  startLogOdds: number,
  signals: readonly { readonly kind: ScoreSignalKind; readonly push: number }[],
  publishedScore: number | null,
  detailByKind: ReadonlyMap<string, string | null> = new Map(),
): Omit<WorkedExample, 'candidateId' | 'displayDomainName' | 'level' | 'nameReasons'> {
  const adjustments: WorkedAdjustment[] = [];
  let logOdds = startLogOdds;
  let shown = Number(formatScore(nameScore));
  let score = nameScore;
  for (const [index, signal] of signals.entries()) {
    logOdds += signal.push;
    score =
      index === signals.length - 1 && publishedScore !== null ? publishedScore : logistic(logOdds);
    const next = Number(formatScore(score));
    adjustments.push({
      kind: signal.kind,
      label: SCORE_SIGNAL_KIND_LABELS[signal.kind],
      direction: signal.push < 0 ? 'lowers' : 'raises',
      changeText: formatScore(Math.abs(next - shown)),
      detail: detailByKind.get(signal.kind) ?? null,
      fromText: formatScore(shown),
      toText: formatScore(next),
      pushText: formatLogOdds(signal.push),
    });
    shown = next;
  }
  return {
    nameScoreText: formatScore(nameScore),
    nameLogOddsText: formatLogOdds(startLogOdds, false),
    adjustments,
    scoreText: formatScore(score),
    scoreLogOddsText: formatLogOdds(logOdds, false),
    nameScore,
    score,
  };
}

function formatLogOdds(value: number, isSigned = true): string {
  const text = Math.abs(value).toFixed(2);
  if (value < 0 && text !== '0.00') {
    return `−${text}`;
  }
  return isSigned ? `+${text}` : text;
}

function logit(score: number): number {
  return Math.log(score / (1 - score));
}

function logistic(logOdds: number): number {
  return 1 / (1 + Math.exp(-logOdds));
}

/** What each published level means once evidence has moved the name score. */
const COMBINED_LEVEL_MEANINGS: Readonly<Record<RiskLevel, string>> = {
  high: 'likely phishing',
  medium: 'not proven either way',
  low: 'the checks point away from phishing',
};

/** What each level means when the name score is all there is. */
const NAME_LEVEL_MEANINGS: Readonly<Record<RiskLevel, string>> = {
  high: 'the name looks most like phishing names',
  medium: 'the name has some of their traits',
  low: 'the name looks ordinary',
};

function buildLevelRows(
  thresholds: Thresholds,
  overview: OverviewFile | null,
  meanings: Readonly<Record<RiskLevel, string>>,
): ScoreLevelRow[] {
  const high = formatScore(thresholds.high);
  const medium = formatScore(thresholds.medium);
  const ranges: Readonly<Record<RiskLevel, string>> = {
    high: `${high} and up`,
    medium: `${medium} to ${high}`,
    low: `Below ${medium}`,
  };
  return LEVELS.map((level) => ({
    level,
    rangeText: ranges[level],
    meaning: meanings[level],
    countText: overview === null ? null : formatExactCount(overview.totals[level]),
  }));
}

/** Four figures in words, from the test names the model never saw while training. */
export function buildAccuracyFigures(model: ModelFile): AccuracyFigure[] {
  const high = findCheck(model, 'high');
  const medium = findCheck(model, 'medium');
  const test = model.split_row_counts.find((split) => split.split === 'test');
  const testRows = test?.rows ?? (high === null ? 0 : countRows(high));
  const figures: AccuracyFigure[] = [];
  if (high !== null) {
    figures.push(
      {
        key: 'precision',
        value: formatPercent(high.test_precision),
        label: 'of the test names it rated High were phishing',
        note: `Precision at High, on ${formatExactCount(testRows)} held-out names.`,
      },
      {
        key: 'recall',
        value: formatPercent(high.test_recall),
        label: 'of the phishing test names reached High',
        note:
          medium === null
            ? 'Recall at High, on the name alone.'
            : `Recall at High. ${formatPercent(medium.test_recall)} reached Medium or High.`,
      },
    );
  }
  figures.push(
    {
      key: 'ranking',
      value: formatPercent(model.metrics.roc_auc),
      label: 'of the time, a phishing name scored above a legitimate one',
      note: 'ROC AUC. A coin toss would score 50%.',
    },
    {
      key: 'training',
      value: formatCount(model.training_rows),
      label: 'labelled names it learned from',
      note: describeTrainingData(model),
    },
  );
  return figures;
}

function findCheck(model: ModelFile, level: ThresholdCheck['level']): ThresholdCheck | null {
  return model.threshold_checks.find((check) => check.level === level) ?? null;
}

function countRows(check: ThresholdCheck): number {
  const counts = check.test_confusion_counts;
  return (
    counts.true_positives + counts.false_positives + counts.false_negatives + counts.true_negatives
  );
}

/** Names that keep their capital in a sentence. */

function describeTrainingData(model: ModelFile): string {
  const total = model.split_row_counts.reduce((sum, split) => sum + split.rows, 0);
  const order = ['train', 'validation', 'test'] as const;
  const shares = order
    .map((name) => model.split_row_counts.find((split) => split.split === name))
    .map((split) => (split === undefined || total === 0 ? null : split.rows / total));
  if (shares.some((share) => share === null)) {
    return 'Some were held back to tune and test it.';
  }
  const split = shares.map((share) => Math.round((share ?? 0) * 100)).join(' / ');
  return `Split ${split} for training, tuning and testing.`;
}

function joinWords(words: readonly string[]): string {
  if (words.length <= 2) {
    return words.join(' and ');
  }
  return `${words.slice(0, -1).join(', ')} and ${words[words.length - 1] ?? ''}`;
}

/**
 * Every feature the model lists, the heaviest first, with their plain words and share of the
 * weight. The table shows the first FEATURE_ROWS_FIRST_SHOWN until the reader expands it.
 */
export function buildFeatures(model: ModelFile): FeaturesView {
  const features = [...model.feature_importance].sort(
    (left, right) => right.mean_abs_contribution - left.mean_abs_contribution,
  );
  const top = features[0]?.mean_abs_contribution ?? 0;
  const total = features.reduce((sum, feature) => sum + feature.mean_abs_contribution, 0);
  const rows: FeatureRow[] = features.map((feature) => {
    const value = feature.mean_abs_contribution;
    const note = MODEL_FEATURE_NOTES[feature.feature] ?? null;
    return {
      key: feature.feature,
      label: feature.label,
      group: note?.group ?? null,
      description: note?.description ?? null,
      barPercent: top > 0 ? (value / top) * 100 : 0,
      shareText: describeShare(value, total),
    };
  });
  const count = formatExactCount(rows.length);
  const firstShownCount = Math.min(rows.length, FEATURE_ROWS_FIRST_SHOWN);
  return {
    rows,
    firstShownCount,
    expandText: `Show all ${count} features`,
    collapseText: `Show the top ${formatExactCount(firstShownCount)}`,
    introText:
      rows.length >= model.feature_count
        ? `All ${count} features, read from the name alone.`
        : `The top ${count} of ${formatExactCount(model.feature_count)} features, all read from the name alone.`,
  };
}

function describeShare(value: number, total: number): string {
  if (value <= 0 || total <= 0) {
    return 'none';
  }
  const share = value / total;
  return share < 0.005 ? 'under 1%' : formatPercent(share);
}

/** The captured pages the image model matched to a brand, by brand. */
export function buildImageModel(
  candidates: readonly CandidateRecord[],
  brands: readonly BrandRecord[],
): ImageModelView {
  const brandNameById = new Map(brands.map((brand) => [brand.brand_id, brand.display_name]));
  const pageCount = candidates.filter((candidate) => candidate.page !== null).length;
  const screenshotCount = candidates.filter(
    (candidate) => (candidate.page?.screenshot ?? null) !== null,
  ).length;
  const matches: ImageMatchExample[] = [];
  const similarities = new Map<string, number>();
  for (const candidate of candidates) {
    const match = candidate.page?.brand_match ?? null;
    if (match === null) {
      continue;
    }
    const brandName =
      match.brand_id === candidate.brand_id
        ? candidate.brand_display_name
        : (brandNameById.get(match.brand_id) ?? match.brand_id);
    similarities.set(candidate.candidate_id, match.similarity);
    matches.push({
      candidateId: candidate.candidate_id,
      displayDomainName: candidate.display_domain_name,
      brandName,
      similarityText: formatPercent(match.similarity, 1),
    });
  }
  const bySimilarity = [...matches].sort(
    (left, right) =>
      (similarities.get(right.candidateId) ?? 0) - (similarities.get(left.candidateId) ?? 0),
  );
  const isCapturedCountKnown =
    screenshotCount >= matches.length && (screenshotCount > 0 || pageCount === 0);
  return {
    matchedText: formatCount(matches.length),
    capturedText: isCapturedCountKnown
      ? `of ${formatCount(screenshotCount)} captured ${screenshotCount === 1 ? 'page' : 'pages'}`
      : `captured ${matches.length === 1 ? 'page looks' : 'pages look'} like a brand`,
    brandsText: describeMatchedBrands(matches, pageCount),
    examples: bySimilarity.slice(0, IMAGE_MATCH_EXAMPLE_COUNT),
  };
}

function describeMatchedBrands(matches: readonly ImageMatchExample[], pageCount: number): string {
  if (matches.length === 0) {
    return pageCount === 0
      ? 'No page has been captured yet.'
      : 'None looks like a brand right now.';
  }
  const counts = new Map<string, number>();
  for (const match of matches) {
    counts.set(match.brandName, (counts.get(match.brandName) ?? 0) + 1);
  }
  const ranked = [...counts.entries()].sort(
    (left, right) => right[1] - left[1] || left[0].localeCompare(right[0]),
  );
  const [first] = ranked;
  if (ranked.length === 1 && first !== undefined) {
    return matches.length === 1
      ? `It looks like ${first[0]}.`
      : `All ${formatCount(matches.length)} look like ${first[0]}.`;
  }
  const named = ranked.slice(0, IMAGE_MATCH_NAMED_BRAND_COUNT);
  const others = ranked.slice(IMAGE_MATCH_NAMED_BRAND_COUNT);
  const parts = named.map(
    ([brand, count], index) =>
      `${formatCount(count)} ${index === 0 ? (count === 1 ? 'looks like' : 'look like') : 'like'} ${brand}`,
  );
  if (others.length > 0) {
    const rest = others.reduce((sum, [, count]) => sum + count, 0);
    parts.push(
      `${formatCount(rest)} like ${formatCount(others.length)} other ${others.length === 1 ? 'brand' : 'brands'}`,
    );
  }
  return `${joinWords(parts)}.`;
}
