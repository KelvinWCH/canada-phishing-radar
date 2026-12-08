import { buildScoreBreakdown } from '../testing/candidate-records';
import {
  buildScoreWaterfall,
  buildWaterfallTable,
  describeStep,
  formatStepValue,
  toScore,
} from './score-waterfall-view';
import type { WaterfallStep } from '../models/score-waterfall-view.models';

function stepAt(steps: readonly WaterfallStep[], index: number): WaterfallStep {
  const step = steps[index];
  if (!step) {
    throw new Error(`No step ${index.toString()}`);
  }
  return step;
}

describe('toScore', () => {
  it('turns log-odds into a score with the logistic function', () => {
    expect(toScore(0, 'log_odds')).toBe(0.5);
    expect(toScore(-1.85, 'log_odds')).toBeCloseTo(0.1359, 4);
  });

  it('caps score points at 1 and never goes below 0', () => {
    expect(toScore(1.4, 'score_points')).toBe(1);
    expect(toScore(-0.2, 'score_points')).toBe(0);
    expect(toScore(0.35, 'score_points')).toBe(0.35);
  });
});

describe('buildScoreWaterfall', () => {
  it('goes from the starting point through each push and calibration to the score', () => {
    const steps = buildScoreWaterfall(buildScoreBreakdown());
    expect(steps.map((step) => step.kind)).toEqual([
      'start',
      'feature',
      'feature',
      'feature',
      'feature',
      'feature',
      'other_features',
      'calibration',
      'score',
    ]);
    expect(stepAt(steps, 0).to).toBeCloseTo(0.1359, 4);
    expect(stepAt(steps, 1)).toMatchObject({
      feature: 'brand_similarity',
      label: 'Contains PolarPay',
      direction: 'raises',
      spans: [{ start: 0, end: 8 }],
    });
    expect(stepAt(steps, 1).from).toBeCloseTo(0.1359, 4);
    expect(stepAt(steps, 1).to).toBeCloseTo(0.4378, 4);
    expect(stepAt(steps, 4)).toMatchObject({ feature: 'top_level_domain', direction: 'lowers' });
    expect(stepAt(steps, 4).to).toBeLessThan(stepAt(steps, 4).from);
  });

  it('names its last step "Score", or what the page calls this model’s score', () => {
    expect(buildScoreWaterfall(buildScoreBreakdown()).at(-1)?.label).toBe('Score');
    expect(
      buildScoreWaterfall(buildScoreBreakdown(), undefined, 'Name score').at(-1),
    ).toMatchObject({ kind: 'score', label: 'Name score' });
  });

  it('starts each step where the one before it ended', () => {
    const steps = buildScoreWaterfall(buildScoreBreakdown());
    for (const [index, step] of steps.entries()) {
      if (index > 0) {
        expect(step.from).toBeCloseTo(stepAt(steps, index - 1).to, 10);
      }
    }
  });

  it('ends the pushes at the published score before calibration, then calibrates', () => {
    const steps = buildScoreWaterfall(buildScoreBreakdown());
    expect(steps.find((step) => step.kind === 'other_features')).toMatchObject({
      label: '1 other feature',
      featureCount: 1,
      to: 0.7251,
    });
    expect(steps.find((step) => step.kind === 'calibration')).toMatchObject({
      from: 0.7251,
      to: 0.72,
      direction: 'lowers',
    });
    expect(steps.at(-1)).toMatchObject({ kind: 'score', from: 0.72, to: 0.72 });
  });

  it('groups the smaller pushes as "N other features", pointing the way they add up', () => {
    const steps = buildScoreWaterfall(buildScoreBreakdown(), 2);
    expect(steps.filter((step) => step.kind === 'feature').map((step) => step.feature)).toEqual([
      'brand_similarity',
      'phishing_word_count',
    ]);
    expect(steps.find((step) => step.kind === 'other_features')).toMatchObject({
      label: '4 other features',
      featureCount: 4,
      direction: 'raises',
    });
  });

  it('shows a lone remaining push on its own instead of a group of one', () => {
    const breakdown = buildScoreBreakdown();
    const steps = buildScoreWaterfall(
      {
        ...breakdown,
        contributions: breakdown.contributions.filter((item) => item.contribution !== 0),
      },
      4,
    );
    expect(steps.filter((step) => step.kind === 'feature')).toHaveLength(5);
    expect(steps.some((step) => step.kind === 'other_features')).toBe(false);
    expect(steps.find((step) => step.feature === 'hyphen_count')?.to).toBe(0.7251);
  });

  it('caps score points at 1 and leaves calibration out when there is none', () => {
    const steps = buildScoreWaterfall({
      model_version: 'rules',
      scale: 'score_points',
      base_value: 0,
      raw_value: 1.2,
      uncalibrated_score: 1,
      score: 1,
      contributions: [
        { feature: 'brand_similarity', label: 'Contains PolarPay', contribution: 0.5, spans: [] },
        { feature: 'phishing_word_count', label: '1 phishing word', contribution: 0.4, spans: [] },
        { feature: 'hyphen_count', label: '1 hyphen', contribution: 0.3, spans: [] },
      ],
    });
    expect(steps.map((step) => [step.kind, step.from, step.to])).toEqual([
      ['start', 0, 0],
      ['feature', 0, 0.5],
      ['feature', 0.5, 0.9],
      ['feature', 0.9, 1],
      ['score', 1, 1],
    ]);
  });
});

describe('waterfall text', () => {
  const steps = buildScoreWaterfall(buildScoreBreakdown());

  it('prints scores at the ends and signed changes between', () => {
    expect(steps.map((step) => formatStepValue(step))).toEqual([
      '0.14',
      '+0.30',
      '+0.22',
      '+0.10',
      '−0.06',
      '+0.02',
      '<0.01',
      '−0.01',
      '0.72',
    ]);
  });

  it('says what each step does to the score', () => {
    expect(describeStep(stepAt(steps, 1))).toBe(': raises the score from 0.14 to 0.44');
    expect(describeStep(stepAt(steps, 4))).toBe(': lowers the score from 0.76 to 0.70');
    expect(describeStep(stepAt(steps, 0))).toBe('');
  });

  it('lists every step with its change and the score after it', () => {
    const table = buildWaterfallTable(steps);
    expect(table.columns).toEqual(['Step', 'Change', 'Score after']);
    expect(table.rows).toHaveLength(steps.length);
    expect(table.rows[0]).toEqual(['Starting point', '', '0.14']);
    expect(table.rows[1]).toEqual(['Contains PolarPay', '+0.30', '0.44']);
    expect(table.rows.at(-1)).toEqual(['Score', '', '0.72']);
  });
});
