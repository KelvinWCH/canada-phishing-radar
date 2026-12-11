import { ChangeDetectionStrategy, Component, input, signal } from '@angular/core';
import type { TrainingSummary } from '../models/how-it-works-view.models';

/**
 * What the name score learned from: the public sources in a sentence, then the live names it was
 * fine-tuned on.
 */
@Component({
  selector: 'app-training-card',
  host: { 'data-testid': 'model-training' },
  templateUrl: './training-card.html',
  styleUrl: './training-card.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class TrainingCard {
  readonly training = input<TrainingSummary | null>(null);

  protected readonly isOpen = signal(false);

  protected onToggle(event: Event): void {
    this.isOpen.set((event.target as HTMLDetailsElement).open);
  }
}
