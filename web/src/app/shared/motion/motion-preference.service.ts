import { DOCUMENT } from '@angular/common';
import { Injectable, inject, signal } from '@angular/core';

const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';

@Injectable({ providedIn: 'root' })
export class MotionPreference {
  private readonly document = inject(DOCUMENT);
  private readonly query = this.readQuery();
  private readonly isReducedSignal = signal(this.query?.matches ?? false);

  readonly isReduced = this.isReducedSignal.asReadonly();

  constructor() {
    this.query?.addEventListener('change', (event) => {
      this.isReducedSignal.set(event.matches);
    });
  }

  private readQuery(): MediaQueryList | null {
    const view = this.document.defaultView;
    return typeof view?.matchMedia === 'function' ? view.matchMedia(REDUCED_MOTION_QUERY) : null;
  }
}
