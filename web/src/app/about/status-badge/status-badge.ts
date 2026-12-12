import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import type { StatusPresentation } from '../../shared/models/contract-labels.models';

/** A state such as "Connected" or "1 failed": its label on a wash of its reserved status color. */
@Component({
  selector: 'app-status-badge',
  templateUrl: './status-badge.html',
  styleUrl: './status-badge.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class StatusBadge {
  readonly status = input.required<StatusPresentation>();
}
