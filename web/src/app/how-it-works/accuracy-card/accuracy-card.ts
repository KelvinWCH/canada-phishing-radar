import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DotMeter } from '../../shared/components/dot-meter/dot-meter';
import type { AccuracySummary } from '../models/how-it-works-view.models';

/**
 * How often the name score is right on test names it never saw, at the high cut-off, in two rows of
 * ten dots: how many of the names it flags are phishing, and how many phishing names it catches.
 */
@Component({
  selector: 'app-accuracy-card',
  imports: [DotMeter, RouterLink],
  host: { 'data-testid': 'model-accuracy' },
  templateUrl: './accuracy-card.html',
  styleUrl: './accuracy-card.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AccuracyCard {
  readonly accuracy = input<AccuracySummary | null>(null);
}
