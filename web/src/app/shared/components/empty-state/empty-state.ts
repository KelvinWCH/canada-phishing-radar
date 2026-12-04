import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/** A calm card for "nothing here": not found, nothing captured, nothing in the window. */
@Component({
  selector: 'app-empty-state',
  templateUrl: './empty-state.html',
  styleUrl: './empty-state.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class EmptyState {
  readonly heading = input.required<string>();
  readonly message = input<string | null>(null);
  readonly icon = input('pi pi-search');
}
