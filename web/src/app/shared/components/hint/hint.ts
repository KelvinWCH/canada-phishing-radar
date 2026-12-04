import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { Tooltip } from 'primeng/tooltip';

/** A small info button that explains a number or a chart. */
@Component({
  selector: 'app-hint',
  imports: [Tooltip],
  templateUrl: './hint.html',
  styleUrl: './hint.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class Hint {
  readonly text = input.required<string>();
}
