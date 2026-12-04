import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import type { AssessmentOutcome } from '../../models/site-data.models';
import { ASSESSMENT_OUTCOME_PRESENTATION } from '../../constants/contract-labels.constants';

/**
 * An assessment outcome as icon, hedged label and status color together, never color alone: signs
 * of phishing wear the critical color, probably legitimate the good one, unclear the neutral gray.
 */
@Component({
  selector: 'app-assessment-badge',
  templateUrl: './assessment-badge.html',
  styleUrl: './assessment-badge.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AssessmentBadge {
  readonly outcome = input.required<AssessmentOutcome>();
  readonly isCompact = input(false);

  protected readonly presentation = computed(() => ASSESSMENT_OUTCOME_PRESENTATION[this.outcome()]);
}
