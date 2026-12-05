import type { RiskLevel } from './site-data.models';
export interface DotColumn {
  readonly start: number;
  readonly end: number;
  readonly count: number;
  readonly dotCount: number;
  readonly isCut: boolean;
  readonly level: RiskLevel | null;
}

export interface DotHistogram {
  readonly columns: readonly DotColumn[];
  readonly unit: number;
  readonly maxDotCount: number;
  readonly hasCutColumn: boolean;
}

export interface AxisTick {
  readonly value: number;
  readonly text: string;
  readonly isCutOff: boolean;
}
