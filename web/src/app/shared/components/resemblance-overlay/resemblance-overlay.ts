import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { Tooltip } from 'primeng/tooltip';
import { InView } from '../../motion/in-view';
import type { ResemblanceCell } from '../../models/resemblance-overlay.models';

/**
 * The resemblance map laid over a sandbox screenshot (inside `SandboxScreenshot`, marked
 * `screenshotOverlay`): a grid over the top of the page in the sandbox window's 16:10 shape, each
 * part tinted by how much less the page looked like the brand's own page with that part covered.
 */
@Component({
  selector: 'app-resemblance-overlay',
  imports: [Tooltip],
  hostDirectives: [InView],
  host: { 'aria-hidden': 'true' },
  templateUrl: './resemblance-overlay.html',
  styleUrl: './resemblance-overlay.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ResemblanceOverlay {
  readonly columnCount = input.required<number>();
  readonly rowCount = input.required<number>();
  readonly cells = input.required<readonly ResemblanceCell[]>();

  protected readonly columnTemplate = computed(
    () => `repeat(${this.columnCount().toString()}, minmax(0, 1fr))`,
  );
  protected readonly rowTemplate = computed(
    () => `repeat(${this.rowCount().toString()}, minmax(0, 1fr))`,
  );
}
