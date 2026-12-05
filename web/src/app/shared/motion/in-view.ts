import {
  DestroyRef,
  Directive,
  ElementRef,
  afterNextRender,
  inject,
  input,
  signal,
} from '@angular/core';
import { MotionPreference } from './motion-preference.service';

const BOTTOM_MARGIN = '0px 0px -8% 0px';

@Directive({
  selector: '[appInView]',
  host: { '[class.is-in-view]': 'isInView()' },
})
export class InView {
  private readonly isInViewSignal = signal(false);

  readonly isInView = this.isInViewSignal.asReadonly();

  readonly inViewRootMargin = input(BOTTOM_MARGIN);

  constructor() {
    const host = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
    const motion = inject(MotionPreference);
    const destroyRef = inject(DestroyRef);

    afterNextRender(() => {
      const view = host.ownerDocument.defaultView;
      if (motion.isReduced() || !view || !('IntersectionObserver' in view)) {
        this.isInViewSignal.set(true);
        return;
      }
      const observer = new view.IntersectionObserver(
        (entries) => {
          if (entries.some((entry) => entry.isIntersecting)) {
            this.isInViewSignal.set(true);
            observer.disconnect();
          }
        },
        { rootMargin: this.inViewRootMargin(), threshold: 0 },
      );
      observer.observe(host);
      destroyRef.onDestroy(() => {
        observer.disconnect();
      });
    });
  }
}
