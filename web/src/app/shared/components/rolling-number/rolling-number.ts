import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { InView } from '../../motion/in-view';
import { MotionPreference } from '../../motion/motion-preference.service';
import { splitRollingCharacters } from '../../motion/rolling-digits';

/**
 * A live figure whose digits roll, like a counter, to each new value: every digit is a strip of 0
 * to 9 moved with a transform, the rightmost first.
 */
@Component({
  selector: 'app-rolling-number',
  hostDirectives: [{ directive: InView, inputs: ['inViewRootMargin'] }],
  host: { '[class.is-still]': 'motion.isReduced()' },
  templateUrl: './rolling-number.html',
  styleUrl: './rolling-number.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class RollingNumber {
  readonly text = input.required<string>();

  protected readonly motion = inject(MotionPreference);
  protected readonly characters = computed(() => splitRollingCharacters(this.text()));
}
