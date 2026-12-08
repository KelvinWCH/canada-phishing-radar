import type { CombinedScoreFile, ScoreSignalSummary } from '../models/site-data.models';
import { SCORE_SIGNAL_KINDS } from '../constants/contract-labels.constants';

const RAISING_KIND_COUNT = 8;

export function buildScoreSignalSummaries(): ScoreSignalSummary[] {
  return SCORE_SIGNAL_KINDS.map((kind, index) => ({
    kind,
    push: index < RAISING_KIND_COUNT ? 1.5 + index * 0.25 : -(index - RAISING_KIND_COUNT + 1),
    candidates: index * 3,
  }));
}

export function buildCombinedScoreFile(
  overrides: Partial<CombinedScoreFile> = {},
): CombinedScoreFile {
  return {
    generated_at: '2026-12-09T05:00:00Z',
    thresholds: { high: 0.38, medium: 0.01 },
    name_log_odds_limit: 2,
    signals: buildScoreSignalSummaries(),
    ...overrides,
  };
}
