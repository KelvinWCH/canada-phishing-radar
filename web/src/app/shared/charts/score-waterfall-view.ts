import type { FeatureContributionRecord, ScoreBreakdownRecord } from '../models/site-data.models';
import { formatScore, formatScoreChange } from '../formats/number-format';
import type { WaterfallDirection, WaterfallStep } from '../models/score-waterfall-view.models';
import { MAX_SHOWN_FEATURES, MIN_SHOWN_CHANGE } from '../constants/score-waterfall-view.constants';

/** The score before calibration for a running total on the breakdown's scale. */
export function toScore(rawValue: number, scale: ScoreBreakdownRecord['scale']): number {
  const score = scale === 'log_odds' ? 1 / (1 + Math.exp(-rawValue)) : rawValue;
  return clampScore(score);
}

function clampScore(score: number): number {
  return Number.isFinite(score) ? Math.min(1, Math.max(0, score)) : 0;
}

function directionOf(contribution: number): WaterfallDirection {
  if (contribution > 0) {
    return 'raises';
  }
  return contribution < 0 ? 'lowers' : 'none';
}

/**
 * The strongest features, each on a row of its own, and the rest folded into one: a feature also
 * folds when it moves the score by less than MIN_SHOWN_CHANGE where it falls, since a row reading
 * "lowers the score from 0.03 to 0.03" tells a reader nothing.
 */
function splitShownFeatures(
  breakdown: ScoreBreakdownRecord,
  maxShown: number,
): { shown: FeatureContributionRecord[]; others: FeatureContributionRecord[] } {
  const byStrength = [...breakdown.contributions].sort(
    (first, second) => Math.abs(second.contribution) - Math.abs(first.contribution),
  );
  const movesEnough = (total: number, contribution: number): boolean =>
    Math.abs(toScore(total + contribution, breakdown.scale) - toScore(total, breakdown.scale)) >=
    MIN_SHOWN_CHANGE;
  const shown: FeatureContributionRecord[] = [];
  const others: FeatureContributionRecord[] = [];
  let total = breakdown.base_value;
  for (const contribution of byStrength) {
    if (shown.length < maxShown && movesEnough(total, contribution.contribution)) {
      shown.push(contribution);
      total += contribution.contribution;
    } else {
      others.push(contribution);
    }
  }
  const onlyOther = others[0];
  if (
    others.length === 1 &&
    onlyOther !== undefined &&
    movesEnough(total, onlyOther.contribution)
  ) {
    return { shown: [...shown, onlyOther], others: [] };
  }
  return { shown, others };
}

/** The waterfall for a breakdown. */
export function buildScoreWaterfall(
  breakdown: ScoreBreakdownRecord,
  maxShown: number = MAX_SHOWN_FEATURES,
  scoreLabel = 'Score',
): WaterfallStep[] {
  const { scale } = breakdown;
  const uncalibratedScore = clampScore(breakdown.uncalibrated_score);
  const score = clampScore(breakdown.score);
  const start = toScore(breakdown.base_value, scale);
  const steps: WaterfallStep[] = [
    {
      kind: 'start',
      feature: null,
      label: 'Starting point',
      from: start,
      to: start,
      direction: 'none',
      spans: [],
      featureCount: 0,
    },
  ];
  const { shown, others } = splitShownFeatures(breakdown, maxShown);
  let total = breakdown.base_value;
  for (const [index, contribution] of shown.entries()) {
    const from = toScore(total, scale);
    total += contribution.contribution;
    const isLastPush = index === shown.length - 1 && others.length === 0;
    steps.push({
      kind: 'feature',
      feature: contribution.feature,
      label: contribution.label,
      from,
      to: isLastPush ? uncalibratedScore : toScore(total, scale),
      direction: directionOf(contribution.contribution),
      spans: contribution.spans,
      featureCount: 1,
    });
  }
  if (others.length > 0) {
    const othersTotal = others.reduce((sum, contribution) => sum + contribution.contribution, 0);
    steps.push({
      kind: 'other_features',
      feature: null,
      label: `${others.length.toString()} other feature${others.length === 1 ? '' : 's'}`,
      from: toScore(total, scale),
      to: uncalibratedScore,
      direction: directionOf(othersTotal),
      spans: [],
      featureCount: others.length,
    });
  }
  if (scale === 'log_odds' || score !== uncalibratedScore) {
    steps.push({
      kind: 'calibration',
      feature: null,
      label: 'Calibration',
      from: uncalibratedScore,
      to: score,
      direction: directionOf(score - uncalibratedScore),
      spans: [],
      featureCount: 0,
    });
  }
  steps.push({
    kind: 'score',
    feature: null,
    label: scoreLabel,
    from: score,
    to: score,
    direction: 'none',
    spans: [],
    featureCount: 0,
  });
  return steps;
}

/** The figure beside a step: a score for the start and the end, a signed change otherwise. */
export function formatStepValue(step: WaterfallStep): string {
  return step.kind === 'start' || step.kind === 'score'
    ? formatScore(step.to)
    : formatScoreChange(step.to - step.from);
}

/** What a step does, in words, for screen readers. */
export function describeStep(step: WaterfallStep): string {
  if (step.kind === 'start' || step.kind === 'score') {
    return '';
  }
  const verb = step.to > step.from ? 'raises' : step.to < step.from ? 'lowers' : 'keeps';
  if (verb !== 'keeps' && formatScore(step.from) === formatScore(step.to)) {
    return `: barely moves the score, which stays at ${formatScore(step.to)}`;
  }
  return verb === 'keeps'
    ? `: keeps the score at ${formatScore(step.to)}`
    : `: ${verb} the score from ${formatScore(step.from)} to ${formatScore(step.to)}`;
}

/** The waterfall as a table, every step with its change and the score after it. */
export function buildWaterfallTable(steps: readonly WaterfallStep[]): {
  readonly columns: readonly string[];
  readonly rows: readonly (readonly string[])[];
} {
  return {
    columns: ['Step', 'Change', 'Score after'],
    rows: steps.map((step) => [
      step.label,
      step.kind === 'start' || step.kind === 'score' ? '' : formatScoreChange(step.to - step.from),
      formatScore(step.to),
    ]),
  };
}
