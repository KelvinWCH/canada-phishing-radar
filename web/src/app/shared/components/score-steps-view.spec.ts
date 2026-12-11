import { buildCandidateRecord, buildCombinedScoreRecord } from '../testing/candidate-records';
import { buildScoreSteps } from './score-steps-view';

describe('buildScoreSteps', () => {
  it('is null for a candidate published without a combined score', () => {
    expect(buildScoreSteps(buildCandidateRecord())).toBeNull();
    expect(buildScoreSteps(buildCandidateRecord({ combined_score: null }))).toBeNull();
  });

  it('goes from the name score through each fact to the published score', () => {
    const candidate = buildCandidateRecord({
      risk_score: 0.9741,
      risk_level: 'high',
      combined_score: buildCombinedScoreRecord({
        name_score: 0.4,
        start_log_odds: -0.4055,
        signals: [
          { kind: 'reported_by_feed', push: 3, detail: 'Listed by PhishTank' },
          { kind: 'long_registered', push: -1, detail: 'Registered on 2019-01-02' },
          { kind: 'shares_with_reported_name', push: 2, detail: 'Shares a hosting address' },
        ],
      }),
    });

    const view = buildScoreSteps(candidate);

    expect(view?.hasMoves).toBe(true);
    expect(view?.steps.map((step) => step.key)).toEqual([
      'name_score',
      'reported_by_feed',
      'long_registered',
      'shares_with_reported_name',
      'score',
    ]);
    expect(view?.steps.map((step) => step.valueText)).toEqual([
      '0.40',
      '+0.53',
      '−0.10',
      '+0.14',
      '0.97',
    ]);
    expect(view?.steps.map((step) => step.direction)).toEqual([
      'none',
      'raises',
      'lowers',
      'raises',
      'none',
    ]);
  });

  it('starts each step where the one before ended, and ends on the published score', () => {
    const candidate = buildCandidateRecord({
      risk_score: 0.8904,
      combined_score: buildCombinedScoreRecord(),
    });

    const steps = buildScoreSteps(candidate)?.steps ?? [];

    for (const [index, step] of steps.entries()) {
      const previous = steps[index - 1];
      if (previous !== undefined) {
        expect(step.from).toBeCloseTo(previous.to, 10);
      }
    }
    expect(steps.at(-1)?.to).toBe(0.8904);
    expect(steps.at(-2)?.to).toBe(0.8904);
  });

  it('labels a fact with its short name and keeps the pipeline’s sentence as detail', () => {
    const steps = buildScoreSteps(
      buildCandidateRecord({ risk_score: 0.8904, combined_score: buildCombinedScoreRecord() }),
    )?.steps;

    expect(steps?.[1]).toMatchObject({
      kind: 'signal',
      label: 'Registered within a week',
      detail: 'Registered on 2026-12-06, 2 days before we first saw it',
      spokenText: ': raises the score from 0.40 to 0.89',
    });
  });

  it('shows the limit as a step when it holds a very high name score back', () => {
    const candidate = buildCandidateRecord({
      risk_score: 0.0002,
      risk_level: 'low',
      combined_score: buildCombinedScoreRecord({
        name_score: 0.99,
        name_level: 'high',
        start_log_odds: 2,
        signals: [
          {
            kind: 'brand_protection_registrar',
            push: -7,
            detail: 'Registered through a brand-protection registrar',
          },
        ],
      }),
    });

    const steps = buildScoreSteps(candidate)?.steps ?? [];

    expect(steps.map((step) => step.kind)).toEqual(['name_score', 'name_limit', 'signal', 'score']);
    expect(steps[1]).toMatchObject({
      direction: 'lowers',
      valueText: '−0.11',
      label: 'Ceiling for a name alone',
    });
    expect(steps[1]?.detail).toContain(
      'scores no higher than 0.88. Only evidence can take it higher.',
    );
    expect(steps[1]?.to).toBeCloseTo(0.8808, 4);
    expect(steps[2]).toMatchObject({ direction: 'lowers', valueText: '−0.88' });
  });

  it('leaves the limit out when it does not move the start', () => {
    const steps = buildScoreSteps(
      buildCandidateRecord({ risk_score: 0.8904, combined_score: buildCombinedScoreRecord() }),
    )?.steps;

    expect(steps?.some((step) => step.kind === 'name_limit')).toBe(false);
  });

  it('says nothing moved a score that no fact pushed', () => {
    const candidate = buildCandidateRecord({
      risk_score: 0.4,
      combined_score: buildCombinedScoreRecord({ signals: [] }),
    });

    const view = buildScoreSteps(candidate);

    expect(view?.hasMoves).toBe(false);
    expect(view?.steps.map((step) => step.valueText)).toEqual(['0.40', '0.40']);
  });

  it('shows the limit alone when it is all that moved the score', () => {
    const candidate = buildCandidateRecord({
      risk_score: 0.8808,
      risk_level: 'high',
      combined_score: buildCombinedScoreRecord({
        name_score: 0.99,
        name_level: 'high',
        start_log_odds: 2,
        signals: [],
      }),
    });

    const view = buildScoreSteps(candidate);

    expect(view?.steps.map((step) => step.kind)).toEqual(['name_score', 'name_limit', 'score']);
    expect(view?.steps[1]?.to).toBe(0.8808);
    expect(view?.steps[1]?.detail).toBe('A name alone scores no higher than 0.88.');
    expect(view?.hasMoves).toBe(true);
  });
});
