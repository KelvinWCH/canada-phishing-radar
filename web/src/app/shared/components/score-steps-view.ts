import type { CandidateRecord } from '../models/site-data.models';
import { scoreAfterPush } from '../formats/combined-score';
import { formatScore, formatScoreChange } from '../formats/number-format';
import type {
  ScoreStepDirection,
  ScoreStep,
  ScoreStepsView,
} from '../models/score-steps-view.models';
import { SCORE_SIGNAL_KIND_LABELS } from '../constants/contract-labels.constants';

const SHOWN_CHANGE = 0.005;

/**
 * Why the name score moved before any evidence: the name model alone may neither clear a name nor
 * condemn it, so its score is held between a floor and a ceiling until evidence moves it.
 */
function describeNameLimit(held: number, isRaised: boolean, hasEvidence: boolean): string {
  const direction = isRaised ? 'lower' : 'higher';
  const limit = `A name alone scores no ${direction} than ${formatScore(held)}.`;
  return hasEvidence ? `${limit} Only evidence can take it ${direction}.` : limit;
}

function logistic(logOdds: number): number {
  return 1 / (1 + Math.exp(-logOdds));
}

function directionOf(change: number): ScoreStepDirection {
  if (change > 0) {
    return 'raises';
  }
  return change < 0 ? 'lowers' : 'none';
}

function describeMove(from: number, to: number): string {
  if (to === from) {
    return `: keeps the score at ${formatScore(to)}`;
  }
  return `: ${to > from ? 'raises' : 'lowers'} the score from ${formatScore(from)} to ${formatScore(to)}`;
}

function marker(kind: 'name_score' | 'score', label: string, score: number): ScoreStep {
  return {
    kind,
    key: kind,
    label,
    detail: null,
    direction: 'none',
    from: score,
    to: score,
    valueText: formatScore(score),
    spokenText: '',
  };
}

/**
 * The steps from the name score to the published score, or null when the candidate carries no
 * combined score (its published score is the name score).
 */
export function buildScoreSteps(candidate: CandidateRecord): ScoreStepsView | null {
  const combined = candidate.combined_score ?? null;
  if (combined === null) {
    return null;
  }
  const steps: ScoreStep[] = [marker('name_score', 'Name score', combined.name_score)];
  let current = combined.name_score;
  const heldStart =
    combined.signals.length > 0 ? logistic(combined.start_log_odds) : candidate.risk_score;
  if (Math.abs(heldStart - current) >= SHOWN_CHANGE) {
    steps.push({
      kind: 'name_limit',
      key: 'name_limit',
      label: heldStart > current ? 'Floor for a name alone' : 'Ceiling for a name alone',
      detail: describeNameLimit(heldStart, heldStart > current, combined.signals.length > 0),
      direction: directionOf(heldStart - current),
      from: current,
      to: heldStart,
      valueText: formatScoreChange(heldStart - current),
      spokenText: describeMove(current, heldStart),
    });
    current = heldStart;
  }
  for (const [index, signal] of combined.signals.entries()) {
    const isLast = index === combined.signals.length - 1;
    const next = isLast ? candidate.risk_score : scoreAfterPush(current, signal.push);
    steps.push({
      kind: 'signal',
      key: signal.kind,
      label: SCORE_SIGNAL_KIND_LABELS[signal.kind],
      detail: signal.detail,
      direction: directionOf(signal.push),
      from: current,
      to: next,
      valueText: formatScoreChange(next - current),
      spokenText: describeMove(current, next),
    });
    current = next;
  }
  steps.push(marker('score', 'Score', candidate.risk_score));
  return { steps, hasMoves: steps.length > 2 };
}
