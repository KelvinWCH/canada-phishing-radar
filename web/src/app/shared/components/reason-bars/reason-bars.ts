import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import type { ScoreReasonRecord } from '../../models/site-data.models';
import { formatContribution } from '../../formats/number-format';
import { InView } from '../../motion/in-view';

/**
 * The model's reasons (SHAP contributions) as a diverging bar chart in HTML: bars to the right
 * raise the risk, bars to the left lower it, around a neutral zero line.
 */
@Component({
  selector: 'app-reason-bars',
  hostDirectives: [InView],
  templateUrl: './reason-bars.html',
  styleUrl: './reason-bars.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ReasonBars {
  readonly reasons = input.required<readonly ScoreReasonRecord[]>();

  protected readonly rows = computed(() => {
    const reasons = this.reasons();
    const largest = Math.max(0.0001, ...reasons.map((reason) => Math.abs(reason.contribution)));
    return reasons.map((reason, index) => ({
      feature: reason.feature,
      delayMilliseconds: 80 + index * 70,
      label: reason.label,
      isRaising: reason.contribution >= 0,
      widthPercent: (Math.abs(reason.contribution) / largest) * 50,
      valueText: formatContribution(reason.contribution),
    }));
  });
}
