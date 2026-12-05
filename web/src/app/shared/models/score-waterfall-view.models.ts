import type { NameSpanRecord } from './site-data.models';
export interface WaterfallStep {
  readonly kind: WaterfallStepKind;
  readonly feature: string | null;
  readonly label: string;
  readonly from: number;
  readonly to: number;
  readonly direction: WaterfallDirection;
  readonly spans: readonly NameSpanRecord[];
  readonly featureCount: number;
}

export type WaterfallStepKind = 'start' | 'feature' | 'other_features' | 'calibration' | 'score';
export type WaterfallDirection = 'raises' | 'lowers' | 'none';
