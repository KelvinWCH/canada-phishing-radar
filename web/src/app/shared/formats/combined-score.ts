import type {
  CandidateRecord,
  CombinedScoreFile,
  ModelFile,
  RiskLevel,
  SiteManifest,
  Thresholds,
} from '../models/site-data.models';

const COMBINED_SCORE_FILE_NAME = 'combined-score.json';

/** Whether the publish scores its candidates with the combined score, by its manifest. */
export function isCombinedScorePublished(manifest: SiteManifest | null): boolean {
  return manifest?.files.includes(COMBINED_SCORE_FILE_NAME) ?? false;
}

/** Whether the candidate's published score is a combined score. */
export function hasCombinedScore(candidate: CandidateRecord): boolean {
  return (candidate.combined_score ?? null) !== null;
}

/** The model's score for the name alone: the published score itself without a combined score. */
export function nameScoreOf(candidate: CandidateRecord): number {
  return candidate.combined_score?.name_score ?? candidate.risk_score;
}

/** The level the model's own thresholds give the name score. */
export function nameLevelOf(candidate: CandidateRecord): RiskLevel {
  return candidate.combined_score?.name_level ?? candidate.risk_level;
}

/**
 * The cut-offs behind the published risk levels: the combined score's own when the candidates carry
 * one, the model's otherwise.
 */
export function findPublishedThresholds(input: {
  readonly combinedScore: CombinedScoreFile | null;
  readonly model: ModelFile | null;
  readonly isScoreCombined: boolean;
}): Thresholds | null {
  if (input.combinedScore !== null) {
    return input.combinedScore.thresholds;
  }
  return input.isScoreCombined ? null : (input.model?.thresholds ?? null);
}

/** Where a score of `from` lands after a push in log-odds: the push as a reader can picture it. */
export function scoreAfterPush(from: number, push: number): number {
  const bounded = Math.min(1 - 1e-9, Math.max(1e-9, from));
  const logOdds = Math.log(bounded / (1 - bounded)) + push;
  return 1 / (1 + Math.exp(-logOdds));
}
