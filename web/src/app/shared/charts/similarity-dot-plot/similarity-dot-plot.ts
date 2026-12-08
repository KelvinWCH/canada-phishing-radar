import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { Tooltip } from 'primeng/tooltip';
import { InView } from '../../motion/in-view';
import type {
  SimilarityDotRow,
  SimilarityAxis,
  LabelAlignment,
} from '../../models/similarity-dot-plot.models';

const LABEL_EDGE_PERCENT = 14;

/**
 * How similar a screenshot is to each of its closest brands and to the closest ordinary pages (an
 * unbranded page and a default page), on one axis, a row each (a dot plot: a narrow range of values
 * reads by position, without a zero).
 */
@Component({
  selector: 'app-similarity-dot-plot',
  imports: [Tooltip],
  hostDirectives: [InView],
  templateUrl: './similarity-dot-plot.html',
  styleUrl: './similarity-dot-plot.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SimilarityDotPlot {
  readonly rows = input.required<readonly SimilarityDotRow[]>();
  readonly axis = input.required<SimilarityAxis>();
  readonly neededText = input.required<string>();

  protected readonly neededPosition = computed(() => this.axis().neededPosition);
  protected readonly neededLabel = computed(() => `Needed ${this.neededText()}`);

  protected readonly neededAlignment = computed<LabelAlignment>(() => {
    const position = this.neededPosition();
    if (position < LABEL_EDGE_PERCENT) {
      return 'is-left';
    }
    return position > 100 - LABEL_EDGE_PERCENT ? 'is-right' : 'is-centred';
  });

  protected readonly label = computed(
    () =>
      `Similarity of the screenshot to its closest brands and to the closest ordinary pages; a match needed ${this.neededText()}`,
  );
}
