import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import type { RiskLevel, Thresholds } from '../../models/site-data.models';
import { formatScore } from '../../formats/number-format';
import { RiskBadge } from '../risk-badge/risk-badge';
import { RISK_LEVEL_LABELS } from '../../constants/contract-labels.constants';

const START_MARKER_LIMIT = 0.08;

/** A candidate's score as a large number over a meter, with the cut-offs behind its level marked. */
@Component({
  selector: 'app-score-meter',
  imports: [RiskBadge],
  templateUrl: './score-meter.html',
  styleUrl: './score-meter.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ScoreMeter {
  readonly score = input.required<number>();
  readonly level = input.required<RiskLevel>();
  readonly thresholds = input<Thresholds | null>(null);

  protected readonly scoreText = computed(() => formatScore(this.score()));
  protected readonly valueText = computed(
    () =>
      `${formatScore(this.score())}, suspected ${RISK_LEVEL_LABELS[this.level()].toLowerCase()} risk`,
  );
  protected readonly markers = computed(() => {
    const thresholds = this.thresholds();
    return thresholds
      ? [
          { label: `Medium ${formatScore(thresholds.medium)}`, position: thresholds.medium },
          { label: `High ${formatScore(thresholds.high)}`, position: thresholds.high },
        ].map((marker) => ({ ...marker, isAtStart: marker.position < START_MARKER_LIMIT }))
      : [];
  });
  protected readonly hasStartMarker = computed(() =>
    this.markers().some((marker) => marker.isAtStart),
  );
}
