import { buildCandidateRecord, buildCombinedScoreRecord } from '../testing/candidate-records';
import { buildCombinedScoreFile } from '../testing/combined-score-files';
import { buildModelFile } from '../testing/model-page-files';
import type { SiteManifest } from '../models/site-data.models';
import {
  findPublishedThresholds,
  hasCombinedScore,
  isCombinedScorePublished,
  nameLevelOf,
  nameScoreOf,
  scoreAfterPush,
} from './combined-score';

function manifestListing(files: string[]): SiteManifest {
  return {
    dataset_kind: 'synthetic-demo',
    files,
    generated_at: '2026-12-09T05:00:00Z',
    model_version: 'risk-model-demo',
    pipeline_version: '0.1.0',
    schema_version: 1,
    sources: [],
  };
}

describe('isCombinedScorePublished', () => {
  it('goes by the manifest listing combined-score.json, whether or not the file reads', () => {
    expect(
      isCombinedScorePublished(manifestListing(['overview.json', 'combined-score.json'])),
    ).toBe(true);
    expect(isCombinedScorePublished(manifestListing(['overview.json', 'model.json']))).toBe(false);
    expect(isCombinedScorePublished(null)).toBe(false);
  });
});

describe('the name score of a candidate', () => {
  it('is the published score when the candidate carries no combined score', () => {
    const candidate = buildCandidateRecord({ risk_score: 0.72, risk_level: 'medium' });
    expect(hasCombinedScore(candidate)).toBe(false);
    expect(nameScoreOf(candidate)).toBe(0.72);
    expect(nameLevelOf(candidate)).toBe('medium');
  });

  it('is the model score beside the combined score', () => {
    const candidate = buildCandidateRecord({
      risk_score: 0.97,
      risk_level: 'high',
      combined_score: buildCombinedScoreRecord({ name_score: 0.41, name_level: 'medium' }),
    });
    expect(hasCombinedScore(candidate)).toBe(true);
    expect(nameScoreOf(candidate)).toBe(0.41);
    expect(nameLevelOf(candidate)).toBe('medium');
  });

  it('treats a null combined score as none', () => {
    expect(hasCombinedScore(buildCandidateRecord({ combined_score: null }))).toBe(false);
  });
});

describe('findPublishedThresholds', () => {
  const model = buildModelFile();
  const combinedScore = buildCombinedScoreFile({ thresholds: { high: 0.38, medium: 0.01 } });

  it("uses the combined score's cut-offs when its file is published", () => {
    expect(findPublishedThresholds({ combinedScore, model, isScoreCombined: true })).toEqual({
      high: 0.38,
      medium: 0.01,
    });
  });

  it("uses the model's cut-offs for publishes from before the combined score", () => {
    expect(findPublishedThresholds({ combinedScore: null, model, isScoreCombined: false })).toEqual(
      model.thresholds,
    );
  });

  it('marks no cut-offs when the scores are combined and their file is missing', () => {
    expect(
      findPublishedThresholds({ combinedScore: null, model, isScoreCombined: true }),
    ).toBeNull();
  });

  it('marks no cut-offs without a model or a combined score', () => {
    expect(
      findPublishedThresholds({ combinedScore: null, model: null, isScoreCombined: false }),
    ).toBeNull();
  });
});

describe('scoreAfterPush', () => {
  it('moves an even score by the logistic of the push', () => {
    expect(scoreAfterPush(0.5, 0)).toBeCloseTo(0.5, 6);
    expect(scoreAfterPush(0.5, 3)).toBeCloseTo(0.9526, 4);
    expect(scoreAfterPush(0.5, -7)).toBeCloseTo(0.0009, 4);
  });

  it('stays inside 0 to 1 at the ends', () => {
    expect(scoreAfterPush(0, 2)).toBeGreaterThanOrEqual(0);
    expect(scoreAfterPush(1, -2)).toBeLessThanOrEqual(1);
    expect(Number.isFinite(scoreAfterPush(1, 5))).toBe(true);
  });
});
