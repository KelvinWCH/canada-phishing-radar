import type { WaterfallStep } from '../../shared/models/score-waterfall-view.models';

export interface WaterfallRow {
  readonly key: string;
  readonly step: WaterfallStep;
  readonly isMarker: boolean;
  readonly isLinked: boolean;
  readonly leftPercent: number;
  readonly widthPercent: number;
  readonly fromPercent: number;
  readonly isGrowingLeftwards: boolean;
  readonly valueText: string;
  readonly spokenText: string;
  readonly delayMilliseconds: number;
}
