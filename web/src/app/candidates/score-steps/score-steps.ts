import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import type { ScoreStep, ScoreStepsView } from '../../shared/models/score-steps-view.models';

const STEP_ICONS: Readonly<Record<ScoreStep['direction'], string>> = {
  raises: 'pi pi-arrow-up-right',
  lowers: 'pi pi-arrow-down-right',
  none: 'pi pi-minus',
};

/**
 * "Facts beyond the name" on the candidate page and in the list's quick view: the name score, each fact
 * beyond the name with the pipeline's sentence and how far it moved the score, and the score they
 * end on.
 */
@Component({
  selector: 'app-score-steps',
  templateUrl: './score-steps.html',
  styleUrl: './score-steps.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ScoreSteps {
  readonly view = input.required<ScoreStepsView>();

  protected readonly icons = STEP_ICONS;
}
