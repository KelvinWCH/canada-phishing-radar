import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import type { RiskLevel } from '../../models/site-data.models';
import { describeRiskBadge } from './risk-badge-view';
import { RISK_LEVEL_BAR_COUNTS } from '../../constants/contract-labels.constants';

/**
 * A risk level shown as a signal glyph (1–3 bars), a label and the reserved color: never color
 * alone.
 */
@Component({
  selector: 'app-risk-badge',
  templateUrl: './risk-badge.html',
  styleUrl: './risk-badge.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class RiskBadge {
  readonly level = input.required<RiskLevel>();
  readonly isCompact = input(false);
  readonly isGlyphOnly = input(false);
  readonly isSuspected = input(true);

  protected readonly text = computed(() => describeRiskBadge(this.level(), this.isSuspected()));
  protected readonly bars = computed(() => {
    const filledCount = RISK_LEVEL_BAR_COUNTS[this.level()];
    return [0, 1, 2].map((index) => ({ index, isFilled: index < filledCount }));
  });
}
