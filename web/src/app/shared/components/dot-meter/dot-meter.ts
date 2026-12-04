import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { filledDotCount } from '../../formats/dot-meter';
import { InView } from '../../motion/in-view';

const DOT_DELAY_STEP_MILLISECONDS = 24;

/**
 * A share as a row of equal dots, filled up to the nearest dot in the ink around it, the rest
 * faint: a unit chart small enough to sit inside a table cell.
 */
@Component({
  selector: 'app-dot-meter',
  hostDirectives: [InView],
  host: { 'aria-hidden': 'true', '[style.--dot-columns]': 'columns()' },
  templateUrl: './dot-meter.html',
  styleUrl: './dot-meter.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DotMeter {
  readonly share = input.required<number>();
  readonly dotCount = input(20);
  readonly columns = input(10);

  protected readonly dots = computed(() => {
    const filled = filledDotCount(this.share(), this.dotCount());
    return Array.from({ length: this.dotCount() }, (_, index) => ({
      isFilled: index < filled,
      delayMilliseconds: index * DOT_DELAY_STEP_MILLISECONDS,
    }));
  });
}
