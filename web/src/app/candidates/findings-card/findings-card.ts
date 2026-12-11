import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { AssessmentBadge } from '../../shared/components/assessment-badge/assessment-badge';
import { SuspectedText } from '../../shared/components/suspected-text/suspected-text';
import type { AssessmentView } from '../../shared/models/candidate-detail-view.models';
import type { EvidenceFactsView } from '../models/evidence-facts-view.models';
import { NO_ASSESSMENT_REASONS_MESSAGE } from '../../shared/constants/candidate-detail-view.constants';

/**
 * The evidence about a candidate, in one card: the assessment's outcome and each of its reasons,
 * with an arrow for the way it points; then the records behind them (registration, certificate,
 * hosting, page, sightings, reports), each with how many other candidates share it, and one line
 * naming the lookups that found nothing.
 */
@Component({
  selector: 'app-findings-card',
  imports: [AssessmentBadge, SuspectedText],
  host: { class: 'pr-card', 'data-testid': 'assessment' },
  templateUrl: './findings-card.html',
  styleUrl: './findings-card.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class FindingsCard {
  readonly assessment = input.required<AssessmentView>();
  readonly evidence = input.required<EvidenceFactsView>();

  protected readonly noReasonsMessage = NO_ASSESSMENT_REASONS_MESSAGE;
}
