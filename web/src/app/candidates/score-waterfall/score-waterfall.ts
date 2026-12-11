import { ChangeDetectionStrategy, Component, computed, input, model, signal } from '@angular/core';
import { Tooltip } from 'primeng/tooltip';
import type { ScoreBreakdownRecord } from '../../shared/models/site-data.models';
import { formatScore } from '../../shared/formats/number-format';
import { InView } from '../../shared/motion/in-view';
import {
  buildScoreWaterfall,
  buildWaterfallTable,
  describeStep,
  formatStepValue,
} from '../../shared/charts/score-waterfall-view';
import type { WaterfallRow } from '../models/score-waterfall.models';
import {
  MAX_SHOWN_FEATURES,
  WATERFALL_AXIS_TICKS,
} from '../../shared/constants/score-waterfall-view.constants';

/**
 * The SHAP waterfall of one score, in HTML: the model's starting point, each feature's push as a
 * bar from where the score stood to where it moved (raises right in the raise color, lowers left in
 * the lower color), the small pushes as one group, calibration as an outlined step, and the score.
 */
@Component({
  selector: 'app-score-waterfall',
  imports: [Tooltip],
  hostDirectives: [InView],
  templateUrl: './score-waterfall.html',
  styleUrl: './score-waterfall.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ScoreWaterfall {
  readonly breakdown = input.required<ScoreBreakdownRecord>();
  readonly scoreLabel = input('Score');
  readonly activeFeature = model<string | null>(null);

  protected readonly isTableView = signal(false);
  protected readonly ticks = WATERFALL_AXIS_TICKS;
  protected readonly tickPercents = WATERFALL_AXIS_TICKS.map((tick) => tick * 100);
  protected readonly formatScore = formatScore;

  protected readonly steps = computed(() =>
    buildScoreWaterfall(this.breakdown(), MAX_SHOWN_FEATURES, this.scoreLabel()),
  );
  protected readonly table = computed(() => buildWaterfallTable(this.steps()));
  protected readonly hasCalibration = computed(() =>
    this.steps().some((step) => step.kind === 'calibration'),
  );

  protected readonly rows = computed<readonly WaterfallRow[]>(() =>
    this.steps().map((step, index) => ({
      key: step.feature ?? step.kind,
      step,
      isMarker: step.kind === 'start' || step.kind === 'score',
      isLinked: step.feature !== null && step.spans.length > 0,
      leftPercent: Math.min(step.from, step.to) * 100,
      widthPercent: Math.abs(step.to - step.from) * 100,
      fromPercent: step.from * 100,
      isGrowingLeftwards: step.to < step.from,
      valueText: formatStepValue(step),
      spokenText: describeStep(step),
      delayMilliseconds: 80 + index * 90,
    })),
  );

  protected setActive(row: WaterfallRow): void {
    if (row.isLinked) {
      this.activeFeature.set(row.step.feature);
    }
  }

  protected clearActive(row: WaterfallRow): void {
    if (row.isLinked && this.activeFeature() === row.step.feature) {
      this.activeFeature.set(null);
    }
  }
}
