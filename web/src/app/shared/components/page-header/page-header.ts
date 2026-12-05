import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/**
 * A page title with an optional eyebrow above it (the section the page belongs to) and a one-line
 * subtitle; actions and badges are projected.
 */
@Component({
  selector: 'app-page-header',
  templateUrl: './page-header.html',
  styleUrl: './page-header.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PageHeader {
  readonly title = input.required<string>();
  readonly kicker = input<string | null>(null);
  readonly subtitle = input<string | null>(null);
}
