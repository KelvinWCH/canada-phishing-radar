import type { ScoreSignalKind } from './site-data.models';
export interface ScoreStep {
  readonly kind: ScoreStepKind;
  readonly key: ScoreSignalKind | ScoreStepKind;
  readonly label: string;
  readonly detail: string | null;
  readonly direction: ScoreStepDirection;
  readonly from: number;
  readonly to: number;
  readonly valueText: string;
  readonly spokenText: string;
}

export interface ScoreStepsView {
  readonly steps: readonly ScoreStep[];
  readonly hasMoves: boolean;
}

export type ScoreStepKind = 'name_score' | 'name_limit' | 'signal' | 'score';
export type ScoreStepDirection = 'raises' | 'lowers' | 'none';
